//! Zero-buffering Bearer authentication and MCP DNS rebinding middlewares.

use std::collections::HashSet;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, HOST, ORIGIN, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use url::Url;

use crate::oauth::{OAuthProvider, constant_time_eq};

/// Default public routes that bypass Bearer authentication.
pub const DEFAULT_PUBLIC_PATHS: &[&str] = &["/health"];

/// Shared state for [`bearer_auth_middleware`].
#[derive(Debug, Clone)]
pub struct BearerAuthState {
    /// Optional static Bearer token (`API_TOKEN`).
    pub api_token: String,
    /// Optional OAuth 2.1 token verifier.
    pub oauth_provider: Option<OAuthProvider>,
    /// Optional RFC 9728 Protected Resource Metadata URL.
    pub resource_metadata_url: Option<String>,
    /// Exact paths that bypass Bearer authentication.
    pub public_paths: Arc<HashSet<String>>,
}

impl BearerAuthState {
    fn www_authenticate_value(&self) -> String {
        if let Some(ref meta_url) = self.resource_metadata_url {
            format!(
                "Bearer error=\"invalid_token\", \
                 error_description=\"Authentication required\", \
                 resource_metadata=\"{meta_url}\""
            )
        } else {
            "Bearer".to_owned()
        }
    }

    fn is_authorized(&self, token: &str) -> bool {
        if !self.api_token.is_empty() && constant_time_eq(token, &self.api_token) {
            return true;
        }
        if let Some(ref provider) = self.oauth_provider {
            return provider.verify_access_token(token).ok().flatten().is_some();
        }
        false
    }
}

/// Enforce Bearer auth (static `API_TOKEN` or OAuth 2.1 access token) without
/// buffering SSE or Streamable HTTP response streams.
pub async fn bearer_auth_middleware(
    State(state): State<BearerAuthState>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if state.public_paths.contains(path) {
        return next.run(request).await;
    }

    if state.api_token.is_empty() && state.oauth_provider.is_none() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "detail": "API_TOKEN is not configured" })),
        )
            .into_response();
    }

    let authorized = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|val| val.to_str().ok())
        .and_then(|raw| raw.split_once(' '))
        .is_some_and(|(scheme, token)| {
            scheme.eq_ignore_ascii_case("bearer") && state.is_authorized(token.trim())
        });

    if !authorized {
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "detail": "Unauthorized" })),
        )
            .into_response();
        if let Ok(header_val) = HeaderValue::from_str(&state.www_authenticate_value()) {
            resp.headers_mut().insert(WWW_AUTHENTICATE, header_val);
        }
        return resp;
    }

    next.run(request).await
}

/// Shared state for [`dns_rebinding_middleware`].
#[derive(Debug, Clone)]
pub struct DnsRebindingState {
    /// Allowed `Host` header entries (`host`, `host:port`, or `host:*`).
    pub allowed_hosts: Arc<Vec<String>>,
    /// Allowed `Origin` header entries (`scheme://host[:port|:*]`).
    pub allowed_origins: Arc<Vec<String>>,
}

/// Enforce MCP DNS rebinding protection (`Host` and `Origin` allowlists).
pub async fn dns_rebinding_middleware(
    State(state): State<DnsRebindingState>,
    request: Request,
    next: Next,
) -> Response {
    let host_header = request
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    let Some(host) = host_header.filter(|h| !h.is_empty()) else {
        return (
            StatusCode::MISDIRECTED_REQUEST,
            Json(json!({ "detail": "Invalid Host header" })),
        )
            .into_response();
    };

    if !is_host_allowed(host, &state.allowed_hosts) {
        tracing::warn!(host = %host, "blocked MCP request with disallowed Host header");
        return (
            StatusCode::MISDIRECTED_REQUEST,
            Json(json!({ "detail": "Invalid Host header" })),
        )
            .into_response();
    }

    if let Some(origin_val) = request.headers().get(ORIGIN) {
        let origin_ok = origin_val
            .to_str()
            .ok()
            .map(str::trim)
            .is_some_and(|origin| is_origin_allowed(origin, &state.allowed_origins));
        if !origin_ok {
            tracing::warn!(origin = ?origin_val, "blocked MCP request with disallowed Origin header");
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "detail": "Invalid Origin header" })),
            )
                .into_response();
        }
    }

    next.run(request).await
}

/// Match an HTTP `Host` header against exact or `host:*` wildcard patterns.
#[must_use]
pub fn is_host_allowed(host: &str, patterns: &[String]) -> bool {
    let normalized = host.trim().to_ascii_lowercase();
    patterns.iter().any(|pattern| {
        let pat = pattern.trim().to_ascii_lowercase();
        if pat.is_empty() {
            return false;
        }
        if let Some(prefix) = pat.strip_suffix(":*") {
            normalized == prefix
                || normalized
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.strip_prefix(':'))
                    .is_some_and(|port| {
                        !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
                    })
        } else {
            normalized == pat
        }
    })
}

/// Match an HTTP `Origin` header against exact or `scheme://host:*` patterns.
#[must_use]
pub fn is_origin_allowed(origin: &str, patterns: &[String]) -> bool {
    let normalized = origin.trim().to_ascii_lowercase();
    let Ok(parsed_origin) = Url::parse(&normalized) else {
        return false;
    };
    let origin_scheme = parsed_origin.scheme();
    let Some(origin_host) = parsed_origin.host_str() else {
        return false;
    };
    let origin_port = parsed_origin.port_or_known_default();

    patterns.iter().any(|pattern| {
        let pat = pattern.trim().to_ascii_lowercase();
        if pat.is_empty() {
            return false;
        }
        if let Some(base) = pat.strip_suffix(":*") {
            Url::parse(base).is_ok_and(|parsed_pat| {
                parsed_pat.scheme() == origin_scheme && parsed_pat.host_str() == Some(origin_host)
            })
        } else {
            Url::parse(&pat).is_ok_and(|parsed_pat| {
                parsed_pat.scheme() == origin_scheme
                    && parsed_pat.host_str() == Some(origin_host)
                    && parsed_pat.port_or_known_default() == origin_port
            })
        }
    })
}
