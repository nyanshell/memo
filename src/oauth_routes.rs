//! Axum HTTP handlers for OAuth 2.1 discovery, DCR, consent, token, and revoke.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Form, Query, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, LOCATION, PRAGMA,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::config::Settings;
use crate::error::AppError;
use crate::oauth::{
    AuthorizationRequestParams, CONSENT_PATH, CSRF_COOKIE_NAME, OAUTH_SCOPES, OAuthClientRecord,
    OAuthError, OAuthProvider, PENDING_AUTH_TTL_SECONDS, build_redirect_url, constant_time_eq,
    generate_hex_secret, render_consent_page, verify_pkce_s256,
};

/// RFC 9728 Protected Resource Metadata path for `/mcp`.
pub const PROTECTED_RESOURCE_MCP_PATH: &str = "/.well-known/oauth-protected-resource/mcp";
/// Root RFC 9728 Protected Resource Metadata alias.
pub const PROTECTED_RESOURCE_ROOT_PATH: &str = "/.well-known/oauth-protected-resource";
/// RFC 8414 Authorization Server Metadata path.
pub const AUTH_SERVER_METADATA_PATH: &str = "/.well-known/oauth-authorization-server";
/// `OpenID` Connect Discovery alias path.
pub const OIDC_METADATA_PATH: &str = "/.well-known/openid-configuration";
/// RFC 7591 Dynamic Client Registration path.
pub const REGISTER_PATH: &str = "/register";
/// OAuth 2.1 authorization endpoint path.
pub const AUTHORIZE_PATH: &str = "/authorize";
/// OAuth 2.1 token endpoint path.
pub const TOKEN_PATH: &str = "/token";
/// RFC 7009 token revocation endpoint path.
pub const REVOKE_PATH: &str = "/revoke";

const X_FRAME_OPTIONS: HeaderName = HeaderName::from_static("x-frame-options");
// Omit form-action so Chromium allows multi-hop OAuth 302 redirect chains
// (e.g. consent -> oauth-redirect.googleusercontent.com -> gemini.google.com).
const CONSENT_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'";

/// Shared state for OAuth HTTP route handlers.
#[derive(Debug, Clone)]
pub struct OAuthRouteState {
    /// Persistent OAuth provider.
    pub provider: OAuthProvider,
    /// Immutable server settings.
    pub settings: Arc<Settings>,
}

/// Mount all enabled OAuth 2.1 routes and return `(router, resource_metadata_url, public_paths)`.
pub fn build_oauth_router(
    provider: OAuthProvider,
    settings: Arc<Settings>,
) -> (Router, String, HashSet<String>) {
    let allow_registration = settings.oauth_allow_registration;
    let resource_metadata_url = format!("{}{}", provider.issuer_url(), PROTECTED_RESOURCE_MCP_PATH);

    let mut public_paths = HashSet::from([
        PROTECTED_RESOURCE_MCP_PATH.to_owned(),
        PROTECTED_RESOURCE_ROOT_PATH.to_owned(),
        AUTH_SERVER_METADATA_PATH.to_owned(),
        OIDC_METADATA_PATH.to_owned(),
        AUTHORIZE_PATH.to_owned(),
        CONSENT_PATH.to_owned(),
        TOKEN_PATH.to_owned(),
        REVOKE_PATH.to_owned(),
    ]);

    let state = OAuthRouteState { provider, settings };

    let mut router = Router::new()
        .route(
            PROTECTED_RESOURCE_MCP_PATH,
            get(protected_resource_metadata).options(cors_preflight),
        )
        .route(
            PROTECTED_RESOURCE_ROOT_PATH,
            get(protected_resource_metadata).options(cors_preflight),
        )
        .route(
            AUTH_SERVER_METADATA_PATH,
            get(authorization_server_metadata).options(cors_preflight),
        )
        .route(
            OIDC_METADATA_PATH,
            get(authorization_server_metadata).options(cors_preflight),
        )
        .route(AUTHORIZE_PATH, get(authorize_handler))
        .route(
            CONSENT_PATH,
            get(consent_form_handler).post(consent_submit_handler),
        )
        .route(TOKEN_PATH, post(token_handler).options(cors_preflight))
        .route(REVOKE_PATH, post(revoke_handler).options(cors_preflight));

    if allow_registration {
        public_paths.insert(REGISTER_PATH.to_owned());
        router = router.route(
            REGISTER_PATH,
            post(register_handler).options(cors_preflight),
        );
    }

    (
        router.with_state(state),
        resource_metadata_url,
        public_paths,
    )
}

#[derive(Debug, Serialize)]
struct OAuthErrorBody<'a> {
    error: &'a str,
    error_description: &'a str,
}

fn oauth_error_response(status: StatusCode, err: &OAuthError) -> Response {
    let mut resp = (
        status,
        Json(OAuthErrorBody {
            error: err.error,
            error_description: &err.error_description,
        }),
    )
        .into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn cors_headers(headers: &mut HeaderMap) {
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type"),
    );
}

async fn cors_preflight() -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    cors_headers(resp.headers_mut());
    resp
}

async fn protected_resource_metadata(State(state): State<OAuthRouteState>) -> Response {
    let body = json!({
        "resource": state.provider.resource_url(),
        "authorization_servers": [state.provider.issuer_url()],
        "scopes_supported": OAUTH_SCOPES,
        "bearer_methods_supported": ["header"],
        "resource_name": "Sphinx Notes MCP",
    });
    let mut resp = Json(body).into_response();
    cors_headers(resp.headers_mut());
    resp
}

async fn authorization_server_metadata(State(state): State<OAuthRouteState>) -> Response {
    let issuer = state.provider.issuer_url();
    let mut map = serde_json::Map::new();
    map.insert("issuer".to_owned(), json!(issuer));
    map.insert(
        "authorization_endpoint".to_owned(),
        json!(format!("{issuer}{AUTHORIZE_PATH}")),
    );
    map.insert(
        "token_endpoint".to_owned(),
        json!(format!("{issuer}{TOKEN_PATH}")),
    );
    if state.settings.oauth_allow_registration {
        map.insert(
            "registration_endpoint".to_owned(),
            json!(format!("{issuer}{REGISTER_PATH}")),
        );
    }
    map.insert(
        "revocation_endpoint".to_owned(),
        json!(format!("{issuer}{REVOKE_PATH}")),
    );
    map.insert("response_types_supported".to_owned(), json!(["code"]));
    map.insert(
        "grant_types_supported".to_owned(),
        json!(["authorization_code", "refresh_token"]),
    );
    map.insert(
        "token_endpoint_auth_methods_supported".to_owned(),
        json!(["client_secret_post", "client_secret_basic", "none"]),
    );
    map.insert(
        "revocation_endpoint_auth_methods_supported".to_owned(),
        json!(["client_secret_post", "client_secret_basic", "none"]),
    );
    map.insert(
        "code_challenge_methods_supported".to_owned(),
        json!(["S256"]),
    );
    map.insert("scopes_supported".to_owned(), json!(OAUTH_SCOPES));

    let mut resp = Json(Value::Object(map)).into_response();
    cors_headers(resp.headers_mut());
    resp
}

#[derive(Debug, Deserialize)]
struct RegistrationPayload {
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(flatten)]
    extra: serde_json::Map<String, Value>,
}

fn build_registered_client(payload: RegistrationPayload) -> Result<OAuthClientRecord, OAuthError> {
    let auth_method = payload
        .token_endpoint_auth_method
        .unwrap_or_else(|| "client_secret_post".to_owned());
    if auth_method == "private_key_jwt" {
        return Err(OAuthError::new(
            "invalid_client_metadata",
            "token_endpoint_auth_method 'private_key_jwt' is not supported",
        ));
    }
    if !matches!(
        auth_method.as_str(),
        "client_secret_post" | "client_secret_basic" | "none"
    ) {
        return Err(OAuthError::new(
            "invalid_client_metadata",
            format!("Unsupported token_endpoint_auth_method '{auth_method}'"),
        ));
    }

    let grant_types = payload
        .grant_types
        .unwrap_or_else(|| vec!["authorization_code".to_owned(), "refresh_token".to_owned()]);
    if !grant_types.iter().any(|g| g == "authorization_code") {
        return Err(OAuthError::new(
            "invalid_client_metadata",
            "grant_types must include 'authorization_code'",
        ));
    }
    if grant_types
        .iter()
        .any(|g| g == "urn:ietf:params:oauth:grant-type:jwt-bearer")
    {
        return Err(OAuthError::new(
            "invalid_client_metadata",
            "grant_types must not include jwt-bearer",
        ));
    }

    let response_types = payload
        .response_types
        .unwrap_or_else(|| vec!["code".to_owned()]);
    if !response_types.iter().any(|r| r == "code") {
        return Err(OAuthError::new(
            "invalid_client_metadata",
            "response_types must include 'code' for authorization_code grant",
        ));
    }

    let effective_scope = match payload.scope {
        None => Some(OAUTH_SCOPES.join(" ")),
        Some(ref raw) => {
            let valid: HashSet<&str> = OAUTH_SCOPES.iter().copied().collect();
            let invalid: Vec<&str> = raw
                .split_whitespace()
                .filter(|s| !valid.contains(s))
                .collect();
            if !invalid.is_empty() {
                return Err(OAuthError::new(
                    "invalid_client_metadata",
                    format!("Requested scopes are not valid: {}", invalid.join(", ")),
                ));
            }
            Some(raw.clone())
        }
    };

    let client_id = Uuid::new_v4().to_string();
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    let (client_secret, client_secret_expires_at) = if auth_method == "none" {
        (None, None)
    } else {
        (Some(generate_hex_secret()), Some(0))
    };

    Ok(OAuthClientRecord {
        client_id,
        client_secret,
        client_id_issued_at: Some(issued_at),
        client_secret_expires_at,
        redirect_uris: payload.redirect_uris,
        token_endpoint_auth_method: Some(auth_method),
        grant_types,
        response_types,
        client_name: payload.client_name,
        scope: effective_scope,
        extra: payload.extra,
    })
}

async fn register_handler(
    State(state): State<OAuthRouteState>,
    body: axum::body::Bytes,
) -> Response {
    let payload: RegistrationPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(err) => {
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                &OAuthError::new(
                    "invalid_client_metadata",
                    format!("Invalid registration JSON: {err}"),
                ),
            );
        }
    };

    let record = match build_registered_client(payload) {
        Ok(rec) => rec,
        Err(err) => return oauth_error_response(StatusCode::BAD_REQUEST, &err),
    };

    if let Err(err) = state.provider.register_client(&record) {
        return oauth_error_response(StatusCode::BAD_REQUEST, &err);
    }

    let mut resp = (StatusCode::CREATED, Json(record)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    cors_headers(resp.headers_mut());
    resp
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    response_type: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    resource: Option<String>,
}

fn redirect_response(location: &str) -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(val) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(LOCATION, val);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn authorize_handler(
    State(state): State<OAuthRouteState>,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let Some(client_id) = query.client_id.filter(|s| !s.trim().is_empty()) else {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            &OAuthError::new("invalid_request", "client_id is required"),
        );
    };
    let client = match state.provider.get_client(&client_id) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                &OAuthError::new("invalid_client", "Unknown client_id"),
            );
        }
        Err(err) => return err.into_response(),
    };

    let redirect_uri = match query.redirect_uri.filter(|s| !s.is_empty()) {
        Some(uri) => {
            if !client.has_redirect_uri(&uri) {
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    &OAuthError::new(
                        "invalid_request",
                        "redirect_uri is not registered for this client",
                    ),
                );
            }
            uri
        }
        None if client.redirect_uris.len() == 1 => client.redirect_uris[0].clone(),
        None => {
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                &OAuthError::new("invalid_request", "redirect_uri is required"),
            );
        }
    };

    let error_redirect = |code: &str, desc: &str| -> Response {
        match build_redirect_url(
            &redirect_uri,
            &[
                ("error", Some(code)),
                ("error_description", Some(desc)),
                ("state", query.state.as_deref()),
            ],
        ) {
            Ok(url) => redirect_response(&url),
            Err(err) => err.into_response(),
        }
    };

    if query.response_type.as_deref() != Some("code") {
        return error_redirect(
            "unsupported_response_type",
            "Only response_type=code is supported",
        );
    }

    let Some(code_challenge) = query.code_challenge.filter(|c| !c.trim().is_empty()) else {
        return error_redirect("invalid_request", "code_challenge is required");
    };
    if query.code_challenge_method.as_deref() != Some("S256") {
        return error_redirect("invalid_request", "code_challenge_method must be S256");
    }

    let valid_scopes: HashSet<&str> = OAUTH_SCOPES.iter().copied().collect();
    let scopes: Vec<String> = match query.scope.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let parsed: Vec<String> = raw.split_whitespace().map(ToOwned::to_owned).collect();
            if parsed.iter().any(|s| !valid_scopes.contains(s.as_str())) {
                return error_redirect("invalid_scope", "One or more requested scopes are invalid");
            }
            parsed
        }
        _ => OAUTH_SCOPES.iter().map(|s| (*s).to_owned()).collect(),
    };

    let auth_params = AuthorizationRequestParams {
        state: query.state.clone(),
        scopes,
        code_challenge,
        redirect_uri: redirect_uri.clone(),
        resource: query.resource,
    };

    match state.provider.start_authorization(&client, auth_params) {
        Ok(consent_url) => redirect_response(&consent_url),
        Err(err) => error_redirect(err.error, &err.error_description),
    }
}

#[derive(Debug, Deserialize)]
struct ConsentQuery {
    #[serde(default)]
    request_id: String,
}

fn apply_consent_headers(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONSENT_CSP),
    );
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
}

async fn consent_form_handler(
    State(state): State<OAuthRouteState>,
    jar: CookieJar,
    Query(query): Query<ConsentQuery>,
) -> Result<(CookieJar, Response), AppError> {
    let pending = state
        .provider
        .get_pending_authorization(&query.request_id)?
        .ok_or_else(|| {
            AppError::BadRequest("Invalid or expired authorization request".to_owned())
        })?;

    let secure_attr = if state.settings.oauth_is_https() {
        "; Secure"
    } else {
        ""
    };
    let raw_cookie = format!(
        "{CSRF_COOKIE_NAME}={}; Max-Age={PENDING_AUTH_TTL_SECONDS}; \
         Path={CONSENT_PATH}; HttpOnly; SameSite=Lax{secure_attr}",
        pending.csrf_token
    );
    let cookie = Cookie::parse(raw_cookie).unwrap_or_else(|_| {
        let mut fallback = Cookie::new(CSRF_COOKIE_NAME, pending.csrf_token.clone());
        fallback.set_http_only(true);
        fallback.set_same_site(SameSite::Lax);
        fallback.set_secure(state.settings.oauth_is_https());
        fallback.set_path(CONSENT_PATH);
        fallback
    });

    let mut resp = Html(render_consent_page(&pending, None)).into_response();
    apply_consent_headers(resp.headers_mut());
    Ok((jar.add(cookie), resp))
}

#[derive(Debug, Deserialize)]
struct ConsentForm {
    #[serde(default)]
    request_id: String,
    #[serde(default)]
    csrf_token: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    password: String,
}

async fn consent_submit_handler(
    State(state): State<OAuthRouteState>,
    jar: CookieJar,
    Form(form): Form<ConsentForm>,
) -> Result<(CookieJar, Response), AppError> {
    let pending = state
        .provider
        .get_pending_authorization(&form.request_id)?
        .ok_or_else(|| {
            AppError::BadRequest("Invalid or expired authorization request".to_owned())
        })?;

    let csrf_cookie = jar.get(CSRF_COOKIE_NAME).map_or_default(Cookie::value);
    if form.csrf_token.is_empty()
        || csrf_cookie.is_empty()
        || !constant_time_eq(&form.csrf_token, &pending.csrf_token)
        || !constant_time_eq(csrf_cookie, &pending.csrf_token)
    {
        return Err(AppError::Forbidden("Invalid CSRF token".to_owned()));
    }

    let removal_cookie = || {
        let mut c = Cookie::from(CSRF_COOKIE_NAME);
        c.set_path(CONSENT_PATH);
        c
    };

    if form.action == "deny" {
        let redirect_url = state.provider.complete_authorization(&pending, false)?;
        return Ok((
            jar.remove(removal_cookie()),
            redirect_response(&redirect_url),
        ));
    }

    let expected_secret = state.settings.oauth_secret();
    if expected_secret.is_empty() {
        return Err(AppError::ServiceUnavailable(
            "OAuth owner secret is not configured".to_owned(),
        ));
    }

    if form.action != "approve" || !constant_time_eq(&form.password, expected_secret) {
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Html(render_consent_page(&pending, Some("Invalid owner secret."))),
        )
            .into_response();
        apply_consent_headers(resp.headers_mut());
        return Ok((jar, resp));
    }

    let redirect_url = state.provider.complete_authorization(&pending, true)?;
    Ok((
        jar.remove(removal_cookie()),
        redirect_response(&redirect_url),
    ))
}

fn extract_basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, encoded) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded_bytes = BASE64_STD.decode(encoded.trim()).ok()?;
    let decoded = String::from_utf8(decoded_bytes).ok()?;
    let (raw_id, raw_secret) = decoded.split_once(':')?;
    let id = percent_decode_str(raw_id).decode_utf8().ok()?.into_owned();
    let secret = percent_decode_str(raw_secret)
        .decode_utf8()
        .ok()?
        .into_owned();
    Some((id, secret))
}

fn authenticate_client(
    provider: &OAuthProvider,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
) -> Result<OAuthClientRecord, (StatusCode, OAuthError)> {
    let basic = extract_basic_credentials(headers);
    let form_id = form.get("client_id").map(String::as_str);
    let form_secret = form.get("client_secret").map(String::as_str);

    let (client_id, presented_secret) = match (&basic, form_id) {
        (Some((bid, bsec)), Some(fid)) => {
            if bid != fid {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    OAuthError::new("invalid_client", "Conflicting client_id in header and form"),
                ));
            }
            (bid.as_str(), Some(bsec.as_str()))
        }
        (Some((bid, bsec)), None) => (bid.as_str(), Some(bsec.as_str())),
        (None, Some(fid)) => (fid, form_secret),
        (None, None) => {
            return Err((
                StatusCode::UNAUTHORIZED,
                OAuthError::new("invalid_client", "client_id is required"),
            ));
        }
    };

    let client = provider
        .get_client(client_id)
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                OAuthError::new("server_error", err.to_string()),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                OAuthError::new("invalid_client", "Invalid client_id"),
            )
        })?;

    if client.auth_method() != "none" {
        let Some(expected) = client.client_secret.as_deref() else {
            return Err((
                StatusCode::UNAUTHORIZED,
                OAuthError::new("invalid_client", "Client secret is not configured"),
            ));
        };
        let Some(supplied_secret) = presented_secret else {
            return Err((
                StatusCode::UNAUTHORIZED,
                OAuthError::new("invalid_client", "Client authentication failed"),
            ));
        };
        if !constant_time_eq(supplied_secret, expected) {
            return Err((
                StatusCode::UNAUTHORIZED,
                OAuthError::new("invalid_client", "Client authentication failed"),
            ));
        }
    }

    Ok(client)
}

async fn token_handler(
    State(state): State<OAuthRouteState>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let client = match authenticate_client(&state.provider, &headers, &form) {
        Ok(c) => c,
        Err((status, err)) => return oauth_error_response(status, &err),
    };

    let grant_type = form.get("grant_type").map_or("", String::as_str);
    let token_result = match grant_type {
        "authorization_code" => handle_authorization_code_grant(&state.provider, &client, &form),
        "refresh_token" => handle_refresh_token_grant(&state.provider, &client, &form),
        _ => Err((
            StatusCode::BAD_REQUEST,
            OAuthError::new(
                "unsupported_grant_type",
                format!("Unsupported grant_type '{grant_type}'"),
            ),
        )),
    };

    match token_result {
        Ok(tokens) => {
            let mut resp = Json(tokens).into_response();
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp.headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            cors_headers(resp.headers_mut());
            resp
        }
        Err((status, err)) => oauth_error_response(status, &err),
    }
}

fn handle_authorization_code_grant(
    provider: &OAuthProvider,
    client: &OAuthClientRecord,
    form: &HashMap<String, String>,
) -> Result<crate::oauth::OAuthTokenResponse, (StatusCode, OAuthError)> {
    let Some(code) = form.get("code").filter(|s| !s.is_empty()) else {
        return Err((
            StatusCode::BAD_REQUEST,
            OAuthError::new("invalid_request", "code is required"),
        ));
    };
    let Some(code_verifier) = form.get("code_verifier").filter(|s| !s.is_empty()) else {
        return Err((
            StatusCode::BAD_REQUEST,
            OAuthError::new("invalid_request", "code_verifier is required"),
        ));
    };

    let record = provider
        .load_authorization_code(&client.client_id, code)
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                OAuthError::new("server_error", err.to_string()),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                OAuthError::new("invalid_grant", "Authorization code is invalid or expired"),
            )
        })?;

    if let Some(redirect_uri) = form.get("redirect_uri")
        && redirect_uri != &record.redirect_uri
    {
        return Err((
            StatusCode::BAD_REQUEST,
            OAuthError::new("invalid_grant", "redirect_uri does not match"),
        ));
    }

    if !verify_pkce_s256(code_verifier, &record.code_challenge) {
        return Err((
            StatusCode::BAD_REQUEST,
            OAuthError::new("invalid_grant", "PKCE code_verifier mismatch"),
        ));
    }

    provider
        .exchange_authorization_code(&record)
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                OAuthError::new("server_error", err.to_string()),
            )
        })
}

fn handle_refresh_token_grant(
    provider: &OAuthProvider,
    client: &OAuthClientRecord,
    form: &HashMap<String, String>,
) -> Result<crate::oauth::OAuthTokenResponse, (StatusCode, OAuthError)> {
    let Some(raw_refresh) = form.get("refresh_token").filter(|s| !s.is_empty()) else {
        return Err((
            StatusCode::BAD_REQUEST,
            OAuthError::new("invalid_request", "refresh_token is required"),
        ));
    };

    let stored = provider
        .load_refresh_token(&client.client_id, raw_refresh)
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                OAuthError::new("server_error", err.to_string()),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                OAuthError::new("invalid_grant", "Refresh token is invalid or expired"),
            )
        })?;

    let scopes = match form.get("scope").map(String::as_str) {
        Some(raw) if !raw.trim().is_empty() => {
            let requested: Vec<String> = raw.split_whitespace().map(ToOwned::to_owned).collect();
            let granted: HashSet<&str> = stored.scopes.iter().map(String::as_str).collect();
            if requested.iter().any(|s| !granted.contains(s.as_str())) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    OAuthError::new("invalid_scope", "Requested scope exceeds original grant"),
                ));
            }
            requested
        }
        _ => stored.scopes.clone(),
    };

    provider
        .exchange_refresh_token(&stored, &scopes)
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                OAuthError::new("server_error", err.to_string()),
            )
        })
}

async fn revoke_handler(
    State(state): State<OAuthRouteState>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let client = match authenticate_client(&state.provider, &headers, &form) {
        Ok(c) => c,
        Err((status, err)) => return oauth_error_response(status, &err),
    };

    if let Some(token) = form.get("token").filter(|s| !s.is_empty())
        && let Err(err) = state.provider.revoke_token(&client.client_id, token)
    {
        return err.into_response();
    }

    let mut resp = StatusCode::OK.into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    cors_headers(resp.headers_mut());
    resp
}
