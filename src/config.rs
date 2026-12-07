//! Runtime configuration loaded from environment variables.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Default API/MCP/OAuth HTTP listener bind address.
pub const DEFAULT_API_LISTEN_ADDR: &str = "0.0.0.0:8001";
/// Default static Sphinx HTML listener bind address.
pub const DEFAULT_DOCS_LISTEN_ADDR: &str = "0.0.0.0:8000";
/// Default allowed `Host` headers for MCP DNS rebinding protection.
pub const DEFAULT_MCP_ALLOWED_HOSTS: &[&str] = &["127.0.0.1:*", "localhost:*"];
/// Default allowed `Origin` headers for MCP DNS rebinding protection.
pub const DEFAULT_MCP_ALLOWED_ORIGINS: &[&str] = &["http://127.0.0.1:*", "http://localhost:*"];
/// Default Git author and committer name for automated note commits.
pub const DEFAULT_GIT_AUTHOR_NAME: &str = "LLM Notes Bot";
/// Default Git author and committer email for automated note commits.
pub const DEFAULT_GIT_AUTHOR_EMAIL: &str = "bot@localhost";
/// Default OAuth access token TTL (1 hour).
pub const DEFAULT_OAUTH_ACCESS_TOKEN_TTL: u64 = 3600;
/// Default OAuth refresh token TTL (30 days).
pub const DEFAULT_OAUTH_REFRESH_TOKEN_TTL: u64 = 2_592_000;

/// Immutable runtime settings for the Sphinx Notes server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Configuration struct mirrors environment flags directly"
)]
pub struct Settings {
    /// Directory containing Markdown notes and `.git`.
    pub docs_dir: PathBuf,
    /// Optional directory containing compiled static Sphinx HTML.
    pub docs_html_dir: Option<PathBuf>,
    /// Listen address for the API/MCP/OAuth server.
    pub api_listen_addr: SocketAddr,
    /// Listen address for the static Sphinx HTML server.
    pub docs_listen_addr: SocketAddr,
    /// Optional static Bearer token for REST API and CLI MCP clients.
    pub api_token: String,
    /// Allowed `Host` header patterns for `/mcp` (supports `host:*`).
    pub mcp_allowed_hosts: Vec<String>,
    /// Allowed `Origin` header patterns for `/mcp` (supports `scheme://host:*`).
    pub mcp_allowed_origins: Vec<String>,
    /// Git author and committer name.
    pub git_author_name: String,
    /// Git author and committer email.
    pub git_author_email: String,
    /// Public OAuth 2.1 issuer URL (empty disables OAuth).
    pub oauth_issuer_url: String,
    /// Optional owner consent password (falls back to `api_token`).
    pub oauth_admin_password: String,
    /// Path to the persistent SQLite database for OAuth clients and tokens.
    pub oauth_db_path: PathBuf,
    /// OAuth access token lifetime in seconds.
    pub oauth_access_token_ttl: u64,
    /// OAuth refresh token lifetime in seconds.
    pub oauth_refresh_token_ttl: u64,
    /// Whether RFC 7591 Dynamic Client Registration (`/register`) is enabled.
    pub oauth_allow_registration: bool,
    /// Optional lowercased hostname allowlist for OAuth redirect URIs.
    pub oauth_allowed_redirect_hosts: Vec<String>,
    /// Unused placeholder avoided; kept clean for future flags.
    pub disable_git_owner_check: bool,
    /// Whether OAuth token verification uses RFC 8707 resource validation.
    pub oauth_validate_resource: bool,
    /// Whether reverse proxy HTTPS headers are respected for cookie `Secure`.
    pub force_secure_cookies: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            docs_dir: PathBuf::from("docs"),
            docs_html_dir: None,
            api_listen_addr: parse_socket_addr(None, DEFAULT_API_LISTEN_ADDR),
            docs_listen_addr: parse_socket_addr(None, DEFAULT_DOCS_LISTEN_ADDR),
            api_token: String::new(),
            mcp_allowed_hosts: DEFAULT_MCP_ALLOWED_HOSTS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            mcp_allowed_origins: DEFAULT_MCP_ALLOWED_ORIGINS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            git_author_name: DEFAULT_GIT_AUTHOR_NAME.to_owned(),
            git_author_email: DEFAULT_GIT_AUTHOR_EMAIL.to_owned(),
            oauth_issuer_url: String::new(),
            oauth_admin_password: String::new(),
            oauth_db_path: PathBuf::from("data/oauth.db"),
            oauth_access_token_ttl: DEFAULT_OAUTH_ACCESS_TOKEN_TTL,
            oauth_refresh_token_ttl: DEFAULT_OAUTH_REFRESH_TOKEN_TTL,
            oauth_allow_registration: true,
            oauth_allowed_redirect_hosts: Vec::new(),
            disable_git_owner_check: true,
            oauth_validate_resource: true,
            force_secure_cookies: false,
        }
    }
}

impl Settings {
    /// Load settings from the current process environment.
    #[must_use]
    pub fn from_env() -> Self {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self::from_lookup(|name| std::env::var(name).ok(), &cwd)
    }

    /// Load settings from a custom environment lookup function (useful in tests).
    #[must_use]
    pub fn from_lookup<F>(lookup: F, cwd: &Path) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_docs = lookup("DOCS_DIR")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "docs".to_owned());
        let docs_dir = resolve_path(Path::new(&raw_docs), cwd);

        // Preserve symlink paths (e.g. `/workspace/html/current`) instead of
        // canonicalizing at startup, so atomic release swaps and pruning of old
        // release directories stay live without restarting the docs server.
        let docs_html_dir = lookup("DOCS_HTML_DIR")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(|v| resolve_preserved_path(Path::new(&v), cwd));

        let raw_db = lookup("OAUTH_DB_PATH")
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "data/oauth.db".to_owned());
        let oauth_db_path = resolve_path(Path::new(&raw_db), cwd);

        let oauth_issuer_url = lookup("OAUTH_ISSUER_URL")
            .map_or_default(|v| v.trim().trim_end_matches('/').to_owned());

        let git_author_name = lookup("GIT_AUTHOR_NAME")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_GIT_AUTHOR_NAME.to_owned());
        let git_author_email = lookup("GIT_AUTHOR_EMAIL")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_GIT_AUTHOR_EMAIL.to_owned());

        Self {
            docs_dir,
            docs_html_dir,
            api_listen_addr: parse_socket_addr(
                lookup("API_LISTEN_ADDR").as_deref(),
                DEFAULT_API_LISTEN_ADDR,
            ),
            docs_listen_addr: parse_socket_addr(
                lookup("DOCS_LISTEN_ADDR").as_deref(),
                DEFAULT_DOCS_LISTEN_ADDR,
            ),
            api_token: lookup("API_TOKEN").unwrap_or_default(),
            mcp_allowed_hosts: parse_csv(
                lookup("MCP_ALLOWED_HOSTS").as_deref(),
                DEFAULT_MCP_ALLOWED_HOSTS,
            ),
            mcp_allowed_origins: parse_csv(
                lookup("MCP_ALLOWED_ORIGINS").as_deref(),
                DEFAULT_MCP_ALLOWED_ORIGINS,
            ),
            git_author_name,
            git_author_email,
            oauth_issuer_url,
            oauth_admin_password: lookup("OAUTH_ADMIN_PASSWORD").unwrap_or_default(),
            oauth_db_path,
            oauth_access_token_ttl: parse_positive_u64(
                lookup("OAUTH_ACCESS_TOKEN_TTL").as_deref(),
                DEFAULT_OAUTH_ACCESS_TOKEN_TTL,
            ),
            oauth_refresh_token_ttl: parse_positive_u64(
                lookup("OAUTH_REFRESH_TOKEN_TTL").as_deref(),
                DEFAULT_OAUTH_REFRESH_TOKEN_TTL,
            ),
            oauth_allow_registration: parse_bool(
                lookup("OAUTH_ALLOW_REGISTRATION").as_deref(),
                true,
            ),
            oauth_allowed_redirect_hosts: parse_optional_lower_csv(
                lookup("OAUTH_ALLOWED_REDIRECT_HOSTS").as_deref(),
            ),
            disable_git_owner_check: true,
            oauth_validate_resource: true,
            force_secure_cookies: false,
        }
    }

    /// Return `true` when OAuth 2.1 issuer URL is configured.
    #[must_use]
    pub fn oauth_enabled(&self) -> bool {
        !self.oauth_issuer_url.is_empty()
    }

    /// Return the canonical MCP resource URL for RFC 9728 / RFC 8707.
    #[must_use]
    pub fn oauth_resource_url(&self) -> String {
        format!("{}/mcp", self.oauth_issuer_url.trim_end_matches('/'))
    }

    /// Return the secret verified on the OAuth owner consent screen.
    #[must_use]
    pub fn oauth_secret(&self) -> &str {
        if self.oauth_admin_password.is_empty() {
            &self.api_token
        } else {
            &self.oauth_admin_password
        }
    }

    /// Return `true` when the configured OAuth issuer uses HTTPS.
    #[must_use]
    pub fn oauth_is_https(&self) -> bool {
        self.force_secure_cookies || self.oauth_issuer_url.starts_with("https://")
    }
}

fn resolve_path(path: &Path, cwd: &Path) -> PathBuf {
    let joined = resolve_preserved_path(path, cwd);
    std::fs::canonicalize(&joined).unwrap_or(joined)
}

fn resolve_preserved_path(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

fn parse_csv(raw: Option<&str>, default: &[&str]) -> Vec<String> {
    if let Some(value) = raw {
        let parsed: Vec<String> = value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    default.iter().map(|s| (*s).to_owned()).collect()
}

fn parse_optional_lower_csv(raw: Option<&str>) -> Vec<String> {
    raw.map_or_default(|value| {
        value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_ascii_lowercase)
            .collect()
    })
}

fn parse_bool(raw: Option<&str>, default: bool) -> bool {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return default;
    };
    matches!(
        value.to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn parse_positive_u64(raw: Option<&str>, default: u64) -> u64 {
    raw.map(str::trim)
        .filter(|v| !v.is_empty())
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default)
}

fn parse_socket_addr(raw: Option<&str>, default: &str) -> SocketAddr {
    raw.map(str::trim)
        .filter(|v| !v.is_empty())
        .and_then(|v| v.parse::<SocketAddr>().ok())
        .or_else(|| default.parse::<SocketAddr>().ok())
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8001)))
}
