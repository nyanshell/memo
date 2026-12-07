//! SQLite-backed OAuth 2.1 + PKCE authorization server provider for MCP.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngExt as _;
use rusqlite::{Connection, OptionalExtension as _, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use url::Url;

use crate::error::AppError;

/// Supported OAuth 2.1 scopes.
pub const OAUTH_SCOPES: &[&str] = &["notes:read", "notes:write"];
/// Lifetime of a pending browser consent request in seconds.
pub const PENDING_AUTH_TTL_SECONDS: u32 = 600;
/// Lifetime of a single-use authorization code in seconds.
pub const AUTH_CODE_TTL_SECONDS: u32 = 300;
/// Path for the HTML owner consent form.
pub const CONSENT_PATH: &str = "/oauth/consent";
/// Double-submit CSRF cookie name for the consent form.
pub const CSRF_COOKIE_NAME: &str = "sphinx_notes_oauth_csrf";
const SUBJECT_OWNER: &str = "owner";

/// Compute a lowercase SHA-256 hex digest so raw tokens are never stored.
#[must_use]
pub fn hash_token(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    hex_encode(&digest)
}

/// Constant-time string comparison (hashes both inputs to fixed 32-byte digests
/// so timing does not leak length or prefix matches).
#[must_use]
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    bool::from(ha.ct_eq(&hb)) && a.len() == b.len()
}

/// Verify an RFC 7636 PKCE `S256` code verifier against its stored challenge.
#[must_use]
pub fn verify_pkce_s256(code_verifier: &str, code_challenge: &str) -> bool {
    if code_verifier.is_empty() || code_challenge.is_empty() {
        return false;
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(digest);
    constant_time_eq(&computed, code_challenge)
}

/// Generate a 256-bit URL-safe unpadded random token.
#[must_use]
pub fn generate_urlsafe_token() -> String {
    let mut buf = [0u8; 32];
    rand::rng().fill(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Generate a 256-bit lowercase hex secret (64 hex chars).
#[must_use]
pub fn generate_hex_secret() -> String {
    let mut buf = [0u8; 32];
    rand::rng().fill(&mut buf);
    hex_encode(&buf)
}

fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn normalize_resource(url: &str) -> String {
    url.trim().trim_end_matches('/').to_owned()
}

fn unix_now_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn unix_now_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Stored RFC 7591 OAuth client metadata (wire-compatible with existing SQLite rows).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClientRecord {
    /// Assigned OAuth client identifier.
    pub client_id: String,
    /// Assigned secret for confidential clients (`None` for `"none"` auth method).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Unix timestamp when `client_id` was issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id_issued_at: Option<i64>,
    /// Unix timestamp when `client_secret` expires (`0` = never expires).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<i64>,
    /// Registered callback redirect URIs.
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// Authentication method for `/token` and `/revoke`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    /// Allowed OAuth grant types.
    #[serde(default = "default_grant_types")]
    pub grant_types: Vec<String>,
    /// Allowed OAuth response types.
    #[serde(default = "default_response_types")]
    pub response_types: Vec<String>,
    /// Human-readable client display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// Space-delimited registered scopes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Preserve any additional RFC 7591 metadata fields cleanly.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

fn default_grant_types() -> Vec<String> {
    vec!["authorization_code".to_owned(), "refresh_token".to_owned()]
}

fn default_response_types() -> Vec<String> {
    vec!["code".to_owned()]
}

impl OAuthClientRecord {
    /// Effective token endpoint auth method (defaults to `"client_secret_post"`).
    #[must_use]
    pub fn auth_method(&self) -> &str {
        self.token_endpoint_auth_method
            .as_deref()
            .unwrap_or("client_secret_post")
    }

    /// Return `true` if `candidate` matches one of the client's registered redirect URIs.
    #[must_use]
    pub fn has_redirect_uri(&self, candidate: &str) -> bool {
        if self.redirect_uris.iter().any(|uri| uri == candidate) {
            return true;
        }
        if let Ok(parsed_candidate) = Url::parse(candidate) {
            return self
                .redirect_uris
                .iter()
                .any(|uri| Url::parse(uri).is_ok_and(|parsed| parsed == parsed_candidate));
        }
        false
    }
}

/// Parameters captured when starting an OAuth 2.1 authorization request.
#[derive(Debug, Clone)]
pub struct AuthorizationRequestParams {
    /// Client-provided opaque state parameter.
    pub state: Option<String>,
    /// Requested scopes.
    pub scopes: Vec<String>,
    /// PKCE `S256` code challenge.
    pub code_challenge: String,
    /// Validated callback redirect URI.
    pub redirect_uri: String,
    /// Optional RFC 8707 target resource URL.
    pub resource: Option<String>,
}

/// Short-lived state held in memory while awaiting owner consent in the browser.
#[derive(Debug, Clone)]
pub struct PendingAuthorization {
    /// Opaque pending request ID.
    pub request_id: String,
    /// Registered OAuth `client_id`.
    pub client_id: String,
    /// Display name shown on the consent page.
    pub client_name: String,
    /// Captured authorization parameters.
    pub params: AuthorizationRequestParams,
    /// Per-request CSRF token bound to the double-submit cookie.
    pub csrf_token: String,
    /// Expiry UNIX timestamp (seconds).
    pub expires_at: f64,
}

/// Short-lived single-use authorization code minted upon owner approval.
#[derive(Debug, Clone)]
pub struct AuthorizationCodeRecord {
    /// Opaque authorization code value.
    pub code: String,
    /// Client ID that owns this code.
    pub client_id: String,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// PKCE `S256` code challenge.
    pub code_challenge: String,
    /// Bound callback redirect URI.
    pub redirect_uri: String,
    /// Bound RFC 8707 resource URL.
    pub resource: String,
    /// Subject identifier.
    pub subject: String,
    /// Expiry UNIX timestamp (seconds).
    pub expires_at: f64,
}

/// Verified access token metadata returned by [`OAuthProvider::verify_access_token`].
#[derive(Debug, Clone)]
pub struct VerifiedAccessToken {
    /// Client ID that owns the token.
    pub client_id: String,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// Expiry UNIX timestamp (seconds).
    pub expires_at: i64,
    /// Bound RFC 8707 resource URL.
    pub resource: Option<String>,
    /// Subject identifier.
    pub subject: Option<String>,
}

/// Stored refresh token metadata.
#[derive(Debug, Clone)]
pub struct StoredRefreshToken {
    /// Raw refresh token presented by the client.
    pub raw_token: String,
    /// Client ID that owns the token.
    pub client_id: String,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// Expiry UNIX timestamp (seconds).
    pub expires_at: i64,
    /// Bound RFC 8707 resource URL.
    pub resource: Option<String>,
    /// Subject identifier.
    pub subject: Option<String>,
}

/// OAuth 2.1 token response body (RFC 6749 §5.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenResponse {
    /// Newly issued Bearer access token.
    pub access_token: String,
    /// Token type (`"Bearer"`).
    pub token_type: String,
    /// Access token TTL in seconds.
    pub expires_in: u64,
    /// Space-delimited granted scopes.
    pub scope: String,
    /// Rotating refresh token.
    pub refresh_token: String,
}

/// Structured OAuth 2.1 error payload.
#[derive(Debug, Clone)]
pub struct OAuthError {
    /// RFC error code (e.g. `"invalid_redirect_uri"`, `"invalid_grant"`).
    pub error: &'static str,
    /// Human-readable error description.
    pub error_description: String,
}

impl OAuthError {
    /// Construct a new OAuth error.
    #[must_use]
    pub fn new(error: &'static str, description: impl Into<String>) -> Self {
        Self {
            error,
            error_description: description.into(),
        }
    }
}

#[derive(Debug, Default)]
struct EphemeralState {
    pending: HashMap<String, PendingAuthorization>,
    auth_codes: HashMap<String, AuthorizationCodeRecord>,
}

/// Single-owner OAuth 2.1 + PKCE provider backed by SQLite (`WAL` mode).
#[derive(Debug, Clone)]
pub struct OAuthProvider {
    db: Arc<Mutex<Connection>>,
    ephemeral: Arc<Mutex<EphemeralState>>,
    resource_url: String,
    issuer_url: String,
    access_token_ttl: u64,
    refresh_token_ttl: u64,
    allowed_redirect_hosts: Arc<HashSet<String>>,
    validate_resource: bool,
}

/// Configuration parameters for [`OAuthProvider::new`].
#[derive(Debug, Clone)]
pub struct OAuthProviderConfig {
    /// Path to the SQLite database file.
    pub db_path: PathBuf,
    /// Canonical protected resource URL (e.g. `https://mcp.example.com/mcp`).
    pub resource_url: String,
    /// Public OAuth issuer URL (e.g. `https://mcp.example.com`).
    pub issuer_url: String,
    /// Access token lifetime in seconds.
    pub access_token_ttl: u64,
    /// Refresh token lifetime in seconds.
    pub refresh_token_ttl: u64,
    /// Optional lowercased hostname allowlist for redirect URIs.
    pub allowed_redirect_hosts: Vec<String>,
    /// Whether to enforce RFC 8707 resource binding on access tokens.
    pub validate_resource: bool,
}

impl OAuthProvider {
    /// Open or initialize the SQLite database (`WAL` mode) and construct the provider.
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] if creating parent directories or
    /// initializing SQLite tables fails.
    pub fn new(config: OAuthProviderConfig) -> Result<Self, AppError> {
        if let Some(parent) = config.db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                AppError::Internal(format!(
                    "Failed to create OAuth DB directory {}: {err}",
                    parent.display()
                ))
            })?;
        }

        let conn = Connection::open(&config.db_path).map_err(|err| {
            AppError::Internal(format!(
                "Failed to open OAuth SQLite DB {}: {err}",
                config.db_path.display()
            ))
        })?;
        conn.busy_timeout(Duration::from_secs(10))
            .map_err(|err| AppError::Internal(format!("Failed to set SQLite timeout: {err}")))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS oauth_clients (
                client_id TEXT PRIMARY KEY,
                metadata_json TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS oauth_tokens (
                token_hash TEXT PRIMARY KEY,
                token_type TEXT NOT NULL,
                client_id TEXT NOT NULL,
                scopes_json TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                resource TEXT,
                subject TEXT
            );
            ",
        )
        .map_err(|err| {
            AppError::Internal(format!("Failed to initialize OAuth SQLite schema: {err}"))
        })?;

        let allowed_hosts: HashSet<String> = config
            .allowed_redirect_hosts
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();

        Ok(Self {
            db: Arc::new(Mutex::new(conn)),
            ephemeral: Arc::new(Mutex::new(EphemeralState::default())),
            resource_url: normalize_resource(&config.resource_url),
            issuer_url: config.issuer_url.trim_end_matches('/').to_owned(),
            access_token_ttl: config.access_token_ttl,
            refresh_token_ttl: config.refresh_token_ttl,
            allowed_redirect_hosts: Arc::new(allowed_hosts),
            validate_resource: config.validate_resource,
        })
    }

    /// Return the configured issuer URL (no trailing slash).
    #[must_use]
    pub fn issuer_url(&self) -> &str {
        &self.issuer_url
    }

    /// Return the canonical protected resource URL.
    #[must_use]
    pub fn resource_url(&self) -> &str {
        &self.resource_url
    }

    /// Check whether `redirect_uri`'s host is permitted by `OAUTH_ALLOWED_REDIRECT_HOSTS`.
    #[must_use]
    pub fn is_redirect_uri_allowed(&self, redirect_uri: &str) -> bool {
        let Ok(parsed) = Url::parse(redirect_uri) else {
            return false;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return false;
        }
        if self.allowed_redirect_hosts.is_empty() {
            return true;
        }
        let host = parsed.host_str().map_or_default(str::to_ascii_lowercase);
        let allowed = self.allowed_redirect_hosts.contains(&host);
        if !allowed {
            tracing::warn!(
                redirect_host = %host,
                redirect_uri = %redirect_uri,
                "rejected OAuth redirect URI outside OAUTH_ALLOWED_REDIRECT_HOSTS"
            );
        }
        allowed
    }

    fn lock_db(&self) -> Result<std::sync::MutexGuard<'_, Connection>, AppError> {
        self.db
            .lock()
            .map_err(|_| AppError::Internal("OAuth SQLite lock poisoned".to_owned()))
    }

    fn lock_ephemeral(&self) -> Result<std::sync::MutexGuard<'_, EphemeralState>, AppError> {
        self.ephemeral
            .lock()
            .map_err(|_| AppError::Internal("OAuth ephemeral state lock poisoned".to_owned()))
    }

    fn prune_expired(&self) -> Result<(), AppError> {
        let cutoff_secs = unix_now_f64();
        {
            let mut state = self.lock_ephemeral()?;
            state
                .pending
                .retain(|_, item| item.expires_at >= cutoff_secs);
            state
                .auth_codes
                .retain(|_, item| item.expires_at >= cutoff_secs);
        }
        let cutoff_unix = unix_now_i64();
        let conn = self.lock_db()?;
        conn.execute(
            "DELETE FROM oauth_tokens WHERE expires_at < ?1",
            params![cutoff_unix],
        )
        .map_err(|err| AppError::Internal(format!("Failed to prune expired tokens: {err}")))?;
        Ok(())
    }

    /// Load a registered OAuth client from SQLite by `client_id`.
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] on database or JSON decoding failure.
    pub fn get_client(&self, client_id: &str) -> Result<Option<OAuthClientRecord>, AppError> {
        let conn = self.lock_db()?;
        let row: Option<String> = conn
            .query_row(
                "SELECT metadata_json FROM oauth_clients WHERE client_id = ?1",
                params![client_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|err| AppError::Internal(format!("SQLite client lookup failed: {err}")))?;
        match row {
            None => Ok(None),
            Some(json_str) => {
                let record = serde_json::from_str(&json_str).map_err(|err| {
                    AppError::Internal(format!("Stored OAuth client JSON invalid: {err}"))
                })?;
                Ok(Some(record))
            }
        }
    }

    /// Persist a dynamically registered OAuth client after validating redirect URIs.
    ///
    /// # Errors
    /// Returns [`OAuthError`] if `client_id` is empty or any redirect URI is disallowed.
    pub fn register_client(&self, client: &OAuthClientRecord) -> Result<(), OAuthError> {
        if client.client_id.trim().is_empty() {
            return Err(OAuthError::new(
                "invalid_client_metadata",
                "client_id is required",
            ));
        }
        if client.redirect_uris.is_empty() {
            return Err(OAuthError::new(
                "invalid_redirect_uri",
                "redirect_uris must contain at least one URI",
            ));
        }
        for uri in &client.redirect_uris {
            if !self.is_redirect_uri_allowed(uri) {
                return Err(OAuthError::new(
                    "invalid_redirect_uri",
                    "Redirect URI host is not allowed",
                ));
            }
        }
        let metadata_json = serde_json::to_string(client).map_err(|err| {
            OAuthError::new(
                "invalid_client_metadata",
                format!("Failed to serialize client metadata: {err}"),
            )
        })?;
        let conn = self
            .lock_db()
            .map_err(|err| OAuthError::new("server_error", err.to_string()))?;
        conn.execute(
            "INSERT OR REPLACE INTO oauth_clients
                 (client_id, metadata_json, created_at)
             VALUES (?1, ?2, ?3)",
            params![client.client_id, metadata_json, unix_now_f64()],
        )
        .map_err(|err| {
            OAuthError::new(
                "server_error",
                format!("Failed to persist OAuth client: {err}"),
            )
        })?;
        Ok(())
    }

    /// Start an authorization request and return the owner consent URL.
    ///
    /// # Errors
    /// Returns [`OAuthError`] if the redirect URI host is disallowed.
    pub fn start_authorization(
        &self,
        client: &OAuthClientRecord,
        params: AuthorizationRequestParams,
    ) -> Result<String, OAuthError> {
        if !self.is_redirect_uri_allowed(&params.redirect_uri) {
            return Err(OAuthError::new(
                "invalid_request",
                "Redirect URI host is not allowed",
            ));
        }
        self.prune_expired()
            .map_err(|err| OAuthError::new("server_error", err.to_string()))?;

        let request_id = generate_urlsafe_token();
        let csrf_token = generate_urlsafe_token();
        let client_name = client
            .client_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| client.client_id.clone());

        let pending = PendingAuthorization {
            request_id: request_id.clone(),
            client_id: client.client_id.clone(),
            client_name,
            params,
            csrf_token,
            expires_at: unix_now_f64() + f64::from(PENDING_AUTH_TTL_SECONDS),
        };
        {
            let mut state = self
                .lock_ephemeral()
                .map_err(|err| OAuthError::new("server_error", err.to_string()))?;
            state.pending.insert(request_id.clone(), pending);
        }

        let query: String = form_urlencoded::Serializer::new(String::new())
            .append_pair("request_id", &request_id)
            .finish();
        Ok(format!("{}{}?{query}", self.issuer_url, CONSENT_PATH))
    }

    /// Look up an active, unexpired pending authorization request.
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] if state locks fail.
    pub fn get_pending_authorization(
        &self,
        request_id: &str,
    ) -> Result<Option<PendingAuthorization>, AppError> {
        self.prune_expired()?;
        let state = self.lock_ephemeral()?;
        Ok(state.pending.get(request_id).cloned())
    }

    /// Consume a pending authorization and build the client callback redirect URL.
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] on lock or URL construction failure.
    pub fn complete_authorization(
        &self,
        pending: &PendingAuthorization,
        approved: bool,
    ) -> Result<String, AppError> {
        {
            let mut state = self.lock_ephemeral()?;
            state.pending.remove(&pending.request_id);
        }

        if !approved {
            return build_redirect_url(
                &pending.params.redirect_uri,
                &[
                    ("error", Some("access_denied")),
                    ("error_description", Some("Authorization denied by owner")),
                    ("state", pending.params.state.as_deref()),
                ],
            );
        }

        let code = generate_urlsafe_token();
        let scopes = if pending.params.scopes.is_empty() {
            OAUTH_SCOPES.iter().map(|s| (*s).to_owned()).collect()
        } else {
            pending.params.scopes.clone()
        };
        let resource = pending
            .params
            .resource
            .as_deref()
            .filter(|r| !r.trim().is_empty())
            .map_or_else(|| self.resource_url.clone(), normalize_resource);

        let record = AuthorizationCodeRecord {
            code: code.clone(),
            client_id: pending.client_id.clone(),
            scopes,
            code_challenge: pending.params.code_challenge.clone(),
            redirect_uri: pending.params.redirect_uri.clone(),
            resource,
            subject: SUBJECT_OWNER.to_owned(),
            expires_at: unix_now_f64() + f64::from(AUTH_CODE_TTL_SECONDS),
        };
        {
            let mut state = self.lock_ephemeral()?;
            state.auth_codes.insert(code.clone(), record);
        }

        build_redirect_url(
            &pending.params.redirect_uri,
            &[
                ("code", Some(code.as_str())),
                ("state", pending.params.state.as_deref()),
            ],
        )
    }

    /// Load an active authorization code belonging to `client_id` without consuming it.
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] on lock/DB error.
    pub fn load_authorization_code(
        &self,
        client_id: &str,
        code: &str,
    ) -> Result<Option<AuthorizationCodeRecord>, AppError> {
        self.prune_expired()?;
        let state = self.lock_ephemeral()?;
        Ok(state
            .auth_codes
            .get(code)
            .filter(|rec| rec.client_id == client_id)
            .cloned())
    }

    /// Consume a verified authorization code and mint an access + refresh token pair.
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] if persisting tokens fails.
    pub fn exchange_authorization_code(
        &self,
        record: &AuthorizationCodeRecord,
    ) -> Result<OAuthTokenResponse, AppError> {
        {
            let mut state = self.lock_ephemeral()?;
            state.auth_codes.remove(&record.code);
        }
        self.prune_expired()?;
        self.issue_token_pair(
            &record.client_id,
            &record.scopes,
            Some(&record.resource),
            Some(&record.subject),
        )
    }

    /// Load a valid refresh token belonging to `client_id` by its SHA-256 hash.
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] on SQLite error.
    pub fn load_refresh_token(
        &self,
        client_id: &str,
        raw_refresh_token: &str,
    ) -> Result<Option<StoredRefreshToken>, AppError> {
        let digest = hash_token(raw_refresh_token);
        let conn = self.lock_db()?;
        let row = query_token_row(&conn, &digest, "refresh")?;
        let Some(token_row) = row else {
            return Ok(None);
        };
        if token_row.client_id != client_id {
            return Ok(None);
        }
        if token_row.expires_at < unix_now_i64() {
            let _ = conn.execute(
                "DELETE FROM oauth_tokens WHERE token_hash = ?1",
                params![digest],
            );
            return Ok(None);
        }
        let scopes: Vec<String> = serde_json::from_str(&token_row.scopes_json).unwrap_or_default();
        Ok(Some(StoredRefreshToken {
            raw_token: raw_refresh_token.to_owned(),
            client_id: token_row.client_id,
            scopes,
            expires_at: token_row.expires_at,
            resource: token_row.resource,
            subject: token_row.subject,
        }))
    }

    /// Rotate a refresh token (deleting the old one) and issue a fresh pair.
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] on SQLite error.
    pub fn exchange_refresh_token(
        &self,
        stored: &StoredRefreshToken,
        scopes: &[String],
    ) -> Result<OAuthTokenResponse, AppError> {
        self.delete_token_hash(&hash_token(&stored.raw_token))?;
        self.prune_expired()?;
        self.issue_token_pair(
            &stored.client_id,
            scopes,
            stored.resource.as_deref(),
            stored.subject.as_deref(),
        )
    }

    /// Verify a Bearer access token by SHA-256 digest, expiry, and RFC 8707 resource.
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] on SQLite error.
    pub fn verify_access_token(
        &self,
        raw_token: &str,
    ) -> Result<Option<VerifiedAccessToken>, AppError> {
        if raw_token.is_empty() {
            return Ok(None);
        }
        let digest = hash_token(raw_token);
        let conn = self.lock_db()?;
        let Some(token_row) = query_token_row(&conn, &digest, "access")? else {
            return Ok(None);
        };
        if token_row.expires_at < unix_now_i64() {
            let _ = conn.execute(
                "DELETE FROM oauth_tokens WHERE token_hash = ?1",
                params![digest],
            );
            return Ok(None);
        }
        if self.validate_resource
            && let Some(ref token_resource) = token_row.resource
            && normalize_resource(token_resource) != self.resource_url
        {
            return Ok(None);
        }
        let scopes: Vec<String> = serde_json::from_str(&token_row.scopes_json).unwrap_or_default();
        Ok(Some(VerifiedAccessToken {
            client_id: token_row.client_id,
            scopes,
            expires_at: token_row.expires_at,
            resource: token_row.resource,
            subject: token_row.subject,
        }))
    }

    /// Revoke an access or refresh token belonging to `client_id` (RFC 7009).
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] on SQLite error.
    pub fn revoke_token(&self, client_id: &str, raw_token: &str) -> Result<(), AppError> {
        let digest = hash_token(raw_token);
        let conn = self.lock_db()?;
        conn.execute(
            "DELETE FROM oauth_tokens WHERE token_hash = ?1 AND client_id = ?2",
            params![digest, client_id],
        )
        .map_err(|err| AppError::Internal(format!("SQLite token revoke failed: {err}")))?;
        Ok(())
    }

    /// Mint and store a new access + refresh token pair (hashes only in SQLite).
    ///
    /// # Errors
    /// Returns [`AppError::Internal`] on SQLite error.
    pub fn issue_token_pair(
        &self,
        client_id: &str,
        scopes: &[String],
        resource: Option<&str>,
        subject: Option<&str>,
    ) -> Result<OAuthTokenResponse, AppError> {
        let now = unix_now_i64();
        let raw_access = generate_urlsafe_token();
        let raw_refresh = generate_urlsafe_token();
        let access_exp = now.saturating_add(i64::try_from(self.access_token_ttl).unwrap_or(3600));
        let refresh_exp =
            now.saturating_add(i64::try_from(self.refresh_token_ttl).unwrap_or(2_592_000));
        let scopes_json = serde_json::to_string(scopes)
            .map_err(|err| AppError::Internal(format!("Failed to serialize scopes: {err}")))?;
        let effective_resource = resource
            .filter(|r| !r.trim().is_empty())
            .map_or_else(|| self.resource_url.clone(), normalize_resource);
        let effective_subject = subject.unwrap_or(SUBJECT_OWNER);

        let conn = self.lock_db()?;
        conn.execute(
            "INSERT INTO oauth_tokens
                 (token_hash, token_type, client_id, scopes_json,
                  expires_at, resource, subject)
             VALUES (?1, 'access', ?2, ?3, ?4, ?5, ?6)",
            params![
                hash_token(&raw_access),
                client_id,
                scopes_json,
                access_exp,
                effective_resource,
                effective_subject,
            ],
        )
        .map_err(|err| AppError::Internal(format!("Failed to store access token: {err}")))?;
        conn.execute(
            "INSERT INTO oauth_tokens
                 (token_hash, token_type, client_id, scopes_json,
                  expires_at, resource, subject)
             VALUES (?1, 'refresh', ?2, ?3, ?4, ?5, ?6)",
            params![
                hash_token(&raw_refresh),
                client_id,
                scopes_json,
                refresh_exp,
                effective_resource,
                effective_subject,
            ],
        )
        .map_err(|err| AppError::Internal(format!("Failed to store refresh token: {err}")))?;

        Ok(OAuthTokenResponse {
            access_token: raw_access,
            token_type: "Bearer".to_owned(),
            expires_in: self.access_token_ttl,
            scope: scopes.join(" "),
            refresh_token: raw_refresh,
        })
    }

    fn delete_token_hash(&self, token_hash: &str) -> Result<(), AppError> {
        let conn = self.lock_db()?;
        conn.execute(
            "DELETE FROM oauth_tokens WHERE token_hash = ?1",
            params![token_hash],
        )
        .map_err(|err| AppError::Internal(format!("Failed to delete token hash: {err}")))?;
        Ok(())
    }
}

#[derive(Debug)]
struct TokenRow {
    client_id: String,
    scopes_json: String,
    expires_at: i64,
    resource: Option<String>,
    subject: Option<String>,
}

fn query_token_row(
    conn: &Connection,
    digest: &str,
    token_type: &str,
) -> Result<Option<TokenRow>, AppError> {
    conn.query_row(
        "SELECT client_id, scopes_json, expires_at, resource, subject
         FROM oauth_tokens
         WHERE token_hash = ?1 AND token_type = ?2",
        params![digest, token_type],
        |r| {
            Ok(TokenRow {
                client_id: r.get(0)?,
                scopes_json: r.get(1)?,
                expires_at: r.get(2)?,
                resource: r.get(3)?,
                subject: r.get(4)?,
            })
        },
    )
    .optional()
    .map_err(|err| AppError::Internal(format!("SQLite {token_type} token lookup failed: {err}")))
}

/// Append OAuth query parameters to a callback redirect URI safely.
///
/// # Errors
/// Returns [`AppError::BadRequest`] if `base_uri` is not a valid URL.
pub fn build_redirect_url(
    base_uri: &str,
    pairs: &[(&str, Option<&str>)],
) -> Result<String, AppError> {
    let mut parsed = Url::parse(base_uri)
        .map_err(|_| AppError::BadRequest("Invalid redirect_uri".to_owned()))?;
    {
        let mut query = parsed.query_pairs_mut();
        for &(key, value) in pairs {
            if let Some(val) = value {
                query.append_pair(key, val);
            }
        }
    }
    Ok(parsed.into())
}

/// Escape HTML special characters for safe template interpolation.
#[must_use]
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render a minimal, CSP-safe HTML owner consent page.
#[must_use]
pub fn render_consent_page(pending: &PendingAuthorization, error_message: Option<&str>) -> String {
    let client_label = html_escape(&pending.client_name);
    let redirect_host_raw = Url::parse(&pending.params.redirect_uri)
        .ok()
        .and_then(|u| {
            u.host_str().map(|host| match u.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_owned(),
            })
        })
        .unwrap_or_else(|| pending.params.redirect_uri.clone());
    let redirect_host = html_escape(&redirect_host_raw);
    let scopes_joined = if pending.params.scopes.is_empty() {
        OAUTH_SCOPES.join(", ")
    } else {
        pending.params.scopes.join(", ")
    };
    let scopes_escaped = html_escape(&scopes_joined);
    let req_id = html_escape(&pending.request_id);
    let csrf = html_escape(&pending.csrf_token);
    let error_block =
        error_message.map_or_default(|msg| format!(r#"<p class="err">{}</p>"#, html_escape(msg)));

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Authorize Sphinx Notes MCP</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 440px;
           margin: 4rem auto; padding: 0 1rem; color: #111; }}
    .card {{ border: 1px solid #ddd; border-radius: 8px; padding: 1.5rem; }}
    .meta {{ background: #f6f8fa; padding: 0.75rem; border-radius: 6px;
             font-size: 0.9rem; margin: 1rem 0; }}
    .err {{ color: #b91c1c; font-weight: 600; }}
    label {{ display: block; font-weight: 600; margin-bottom: 0.4rem; }}
    input[type="password"] {{ width: 100%; padding: 0.5rem;
                              box-sizing: border-box; margin-bottom: 1rem; }}
    .actions {{ display: flex; gap: 0.75rem; }}
    button {{ padding: 0.55rem 1.1rem; border-radius: 6px; cursor: pointer;
              border: 1px solid #ccc; font-weight: 600; }}
    button.approve {{ background: #1d4ed8; color: #fff;
                      border-color: #1d4ed8; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Authorize MCP Client</h1>
    <p><strong>{client_label}</strong> requests access to Sphinx Notes.</p>
    <div class="meta">
      <div><strong>Redirect host:</strong> {redirect_host}</div>
      <div><strong>Scopes:</strong> {scopes_escaped}</div>
    </div>
    {error_block}
    <form method="post" action="{CONSENT_PATH}">
      <input type="hidden" name="request_id" value="{req_id}">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <label for="password">Owner secret</label>
      <input id="password" name="password" type="password"
             autocomplete="current-password" autofocus>
      <div class="actions">
        <button type="submit" name="action" value="approve"
                class="approve">Approve</button>
        <button type="submit" name="action" value="deny">Deny</button>
      </div>
    </form>
  </div>
</body>
</html>
"#
    )
}
