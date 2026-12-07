//! Static read-only Sphinx HTML documentation server.

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, REFERRER_POLICY, RETRY_AFTER, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use tower_http::compression::CompressionLayer;
use tower_http::services::ServeDir;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;

/// Create a standalone read-only Axum router serving static Sphinx HTML.
///
/// Serves files dynamically from `html_dir` (supporting atomic symlink swaps
/// like `/workspace/html/current`) with `gzip`/`br` compression and defensive
/// response headers.
pub fn create_docs_router(html_dir: PathBuf) -> Router {
    let shared_dir = Arc::new(html_dir.clone());
    let fallback_service = get(docs_fallback_handler).with_state(shared_dir);
    let serve_dir = ServeDir::new(html_dir)
        .append_index_html_on_directories(true)
        .fallback(fallback_service);

    Router::new()
        .route("/_health", get(docs_health_handler))
        .fallback_service(serve_dir)
        .layer(CompressionLayer::new())
        .layer(SetResponseHeaderLayer::if_not_present(
            X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        ))
        .layer(TraceLayer::new_for_http())
}

async fn docs_health_handler() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn docs_fallback_handler(State(html_dir): State<Arc<PathBuf>>) -> Response {
    if !html_dir.exists() {
        let mut resp = (
            StatusCode::SERVICE_UNAVAILABLE,
            Html(
                "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
                 <title>Building documentation</title></head><body>\
                 <h1>Documentation is building</h1>\
                 <p>Sphinx is compiling the initial HTML output. Refresh shortly.</p>\
                 </body></html>",
            ),
        )
            .into_response();
        resp.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("2"));
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return resp;
    }

    (
        StatusCode::NOT_FOUND,
        Html(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <title>404 Not Found</title></head><body>\
             <h1>404 Not Found</h1></body></html>",
        ),
    )
        .into_response()
}
