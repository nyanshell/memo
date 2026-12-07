//! Typed application errors mapped to HTTP JSON responses.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use thiserror::Error;

/// Domain and HTTP error variants for the Sphinx Notes API.
#[derive(Debug, Error)]
pub enum AppError {
    /// Invalid client input such as path traversal or malformed commit hash.
    #[error("{0}")]
    BadRequest(String),

    /// Missing or invalid authentication credentials.
    #[error("{0}")]
    Unauthorized(String),

    /// Authenticated or public action denied (e.g., CSRF mismatch or Origin block).
    #[error("{0}")]
    Forbidden(String),

    /// Requested note or resource does not exist.
    #[error("{0}")]
    NotFound(String),

    /// Conflict such as a Git revert merge conflict or unknown commit hash.
    #[error("{0}")]
    Conflict(String),

    /// Required runtime secret or dependency is not configured.
    #[error("{0}")]
    ServiceUnavailable(String),

    /// Unexpected server-side error (logged internally).
    #[error("{0}")]
    Internal(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, detail) = match self {
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg),
            Self::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, msg),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, msg),
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, msg),
            Self::Conflict(msg) => (StatusCode::CONFLICT, msg),
            Self::ServiceUnavailable(msg) => (StatusCode::SERVICE_UNAVAILABLE, msg),
            Self::Internal(msg) => {
                tracing::error!(error = %msg, "internal server error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal server error".to_owned(),
                )
            }
        };

        (status, Json(json!({ "detail": detail }))).into_response()
    }
}
