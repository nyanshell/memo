//! Axum API + MCP + OAuth 2.1 application router factory.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Path, Query, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router, middleware};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tower_http::trace::TraceLayer;

use crate::auth::{
    BearerAuthState, DEFAULT_PUBLIC_PATHS, DnsRebindingState, bearer_auth_middleware,
    dns_rebinding_middleware,
};
use crate::config::Settings;
use crate::error::AppError;
use crate::git_ops::{
    CommitEntry, DeleteNoteResult, NotesRepository, RollbackResult, WriteNoteResult,
};
use crate::mcp::build_mcp_service;
use crate::oauth::{OAuthProvider, OAuthProviderConfig};
use crate::oauth_routes::build_oauth_router;

#[derive(Debug, Clone)]
struct ApiState {
    repo: NotesRepository,
}

#[derive(Debug, Deserialize)]
struct NotePayload {
    content: String,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DeleteNoteQuery {
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitLogQuery {
    #[serde(default = "default_log_limit")]
    limit: usize,
}

fn default_log_limit() -> usize {
    10
}

#[derive(Debug, Deserialize)]
struct RevertPayload {
    commit_hash: String,
}

#[derive(Debug, Serialize)]
struct NotesListResponse {
    notes: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ReadNoteResponse {
    path: String,
    content: String,
}

#[derive(Debug, Serialize)]
struct GitLogResponse {
    history: Vec<CommitEntry>,
}

/// Create the Axum API + MCP + OAuth 2.1 router with a fresh cancellation token.
///
/// # Errors
/// Returns [`AppError`] if OAuth SQLite initialization fails.
pub fn create_api_router(settings: Settings) -> Result<Router, AppError> {
    create_api_router_with_shutdown(settings, CancellationToken::new())
}

/// Create the Axum API + MCP + OAuth 2.1 router bound to a shutdown token.
///
/// # Errors
/// Returns [`AppError`] if OAuth SQLite initialization fails.
pub fn create_api_router_with_shutdown(
    settings: Settings,
    cancellation_token: CancellationToken,
) -> Result<Router, AppError> {
    let settings = Arc::new(settings);
    let repo = NotesRepository::new(&settings);

    let mut public_paths: HashSet<String> = DEFAULT_PUBLIC_PATHS
        .iter()
        .map(|p| (*p).to_owned())
        .collect();

    let (oauth_provider, resource_metadata_url, oauth_router) = if settings.oauth_enabled() {
        let provider = OAuthProvider::new(OAuthProviderConfig {
            db_path: settings.oauth_db_path.clone(),
            resource_url: settings.oauth_resource_url(),
            issuer_url: settings.oauth_issuer_url.clone(),
            access_token_ttl: settings.oauth_access_token_ttl,
            refresh_token_ttl: settings.oauth_refresh_token_ttl,
            allowed_redirect_hosts: settings.oauth_allowed_redirect_hosts.clone(),
            validate_resource: settings.oauth_validate_resource,
        })?;
        let (router, meta_url, oauth_public) =
            build_oauth_router(provider.clone(), Arc::clone(&settings));
        public_paths.extend(oauth_public);
        (Some(provider), Some(meta_url), Some(router))
    } else {
        (None, None, None)
    };

    let mcp_service = build_mcp_service(repo.clone(), cancellation_token);
    let dns_state = DnsRebindingState {
        allowed_hosts: Arc::new(settings.mcp_allowed_hosts.clone()),
        allowed_origins: Arc::new(settings.mcp_allowed_origins.clone()),
    };
    let mcp_router = Router::new()
        .route_service("/mcp", mcp_service.clone())
        .route_service("/mcp/", mcp_service)
        .layer(middleware::from_fn_with_state(
            dns_state,
            dns_rebinding_middleware,
        ));

    let rest_router = Router::new()
        .route("/health", get(health_handler))
        .route("/notes", get(list_notes_handler))
        .route(
            "/notes/{*path}",
            get(read_note_handler)
                .put(write_note_handler)
                .delete(delete_note_handler),
        )
        .route("/git/log", get(git_log_handler))
        .route("/git/revert", post(git_revert_handler))
        .with_state(ApiState { repo });

    let mut app = rest_router.merge(mcp_router);
    if let Some(oauth) = oauth_router {
        app = app.merge(oauth);
    }

    let auth_state = BearerAuthState {
        api_token: settings.api_token.clone(),
        oauth_provider,
        resource_metadata_url,
        public_paths: Arc::new(public_paths),
    };

    Ok(app
        .layer(middleware::from_fn_with_state(
            auth_state,
            bearer_auth_middleware,
        ))
        .layer(middleware::from_fn(request_log_middleware))
        .layer(TraceLayer::new_for_http()))
}

async fn request_log_middleware(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    // Log path only (never query strings) so OAuth codes/states are not logged.
    let path = request.uri().path().to_owned();
    let start = Instant::now();
    let response = next.run(request).await;
    let status = response.status().as_u16();
    let elapsed_ms = start.elapsed().as_millis();
    if path != "/health" {
        tracing::info!(%method, %path, status, elapsed_ms, "http request");
    }
    response
}

async fn health_handler() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn list_notes_handler(
    State(state): State<ApiState>,
) -> Result<Json<NotesListResponse>, AppError> {
    let notes = state.repo.list_notes()?;
    Ok(Json(NotesListResponse { notes }))
}

async fn read_note_handler(
    State(state): State<ApiState>,
    Path(path): Path<String>,
) -> Result<Json<ReadNoteResponse>, AppError> {
    let (rel, content) = state.repo.read_note(&path)?;
    Ok(Json(ReadNoteResponse { path: rel, content }))
}

async fn write_note_handler(
    State(state): State<ApiState>,
    Path(path): Path<String>,
    Json(payload): Json<NotePayload>,
) -> Result<Json<WriteNoteResult>, AppError> {
    let res = state
        .repo
        .write_note(&path, &payload.content, payload.message.as_deref())
        .await?;
    Ok(Json(res))
}

async fn delete_note_handler(
    State(state): State<ApiState>,
    Path(path): Path<String>,
    Query(query): Query<DeleteNoteQuery>,
) -> Result<Json<DeleteNoteResult>, AppError> {
    let res = state
        .repo
        .delete_note(&path, query.message.as_deref())
        .await?;
    Ok(Json(res))
}

async fn git_log_handler(
    State(state): State<ApiState>,
    Query(query): Query<GitLogQuery>,
) -> Result<Json<GitLogResponse>, AppError> {
    let history = state.repo.git_history(query.limit)?;
    Ok(Json(GitLogResponse { history }))
}

async fn git_revert_handler(
    State(state): State<ApiState>,
    Json(payload): Json<RevertPayload>,
) -> Result<Json<RollbackResult>, AppError> {
    let res = state.repo.rollback_commit(&payload.commit_hash).await?;
    Ok(Json(res))
}
