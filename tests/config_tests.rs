//! Unit tests for configuration parsing and Host/Origin matching.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use sphinx_notes::auth::{is_host_allowed, is_origin_allowed};
use sphinx_notes::config::{
    DEFAULT_GIT_AUTHOR_EMAIL, DEFAULT_GIT_AUTHOR_NAME, DEFAULT_MCP_ALLOWED_HOSTS,
    DEFAULT_MCP_ALLOWED_ORIGINS, DEFAULT_OAUTH_ACCESS_TOKEN_TTL, DEFAULT_OAUTH_REFRESH_TOKEN_TTL,
    Settings,
};

fn make_lookup(entries: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
    let map: HashMap<String, String> = entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key: &str| map.get(key).cloned()
}

#[test]
fn settings_from_lookup_defaults() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let settings = Settings::from_lookup(make_lookup(&[]), tmp.path());

    assert_eq!(settings.docs_dir, tmp.path().join("docs"));
    assert_eq!(settings.docs_html_dir, None);
    assert_eq!(settings.api_token, "");
    assert_eq!(
        settings.mcp_allowed_hosts,
        DEFAULT_MCP_ALLOWED_HOSTS
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        settings.mcp_allowed_origins,
        DEFAULT_MCP_ALLOWED_ORIGINS
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<Vec<_>>()
    );
    assert_eq!(settings.git_author_name, DEFAULT_GIT_AUTHOR_NAME);
    assert_eq!(settings.git_author_email, DEFAULT_GIT_AUTHOR_EMAIL);
    assert!(!settings.oauth_enabled());
    assert_eq!(
        settings.oauth_access_token_ttl,
        DEFAULT_OAUTH_ACCESS_TOKEN_TTL
    );
    assert_eq!(
        settings.oauth_refresh_token_ttl,
        DEFAULT_OAUTH_REFRESH_TOKEN_TTL
    );
    assert!(settings.oauth_allow_registration);
    assert_eq!(settings.oauth_allowed_redirect_hosts, Vec::<String>::new());
    Ok(())
}

#[test]
fn settings_from_lookup_custom_lan_values() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let custom_docs = tmp.path().join("custom-docs");
    fs::create_dir_all(&custom_docs)?;
    let custom_docs_str = custom_docs.to_string_lossy().into_owned();

    let lookup = make_lookup(&[
        ("DOCS_DIR", &custom_docs_str),
        ("DOCS_HTML_DIR", "html/current"),
        ("API_LISTEN_ADDR", "127.0.0.1:9001"),
        ("DOCS_LISTEN_ADDR", "127.0.0.1:9000"),
        ("API_TOKEN", "lan-secret-token"),
        (
            "MCP_ALLOWED_HOSTS",
            " 127.0.0.1:* , 192.0.2.10:* , , notes.local:* ",
        ),
        (
            "MCP_ALLOWED_ORIGINS",
            "http://192.0.2.10:*, http://notes.local:*",
        ),
        ("GIT_AUTHOR_NAME", "Custom Bot"),
        ("GIT_AUTHOR_EMAIL", "custom@example.com"),
    ]);

    let settings = Settings::from_lookup(lookup, tmp.path());
    assert_eq!(settings.docs_dir, fs::canonicalize(&custom_docs)?);
    assert_eq!(
        settings.docs_html_dir,
        Some(tmp.path().join("html/current"))
    );
    assert_eq!(settings.api_listen_addr.port(), 9001);
    assert_eq!(settings.docs_listen_addr.port(), 9000);
    assert_eq!(settings.api_token, "lan-secret-token");
    assert_eq!(
        settings.mcp_allowed_hosts,
        vec!["127.0.0.1:*", "192.0.2.10:*", "notes.local:*"]
    );
    assert_eq!(
        settings.mcp_allowed_origins,
        vec!["http://192.0.2.10:*", "http://notes.local:*"]
    );
    assert_eq!(settings.git_author_name, "Custom Bot");
    assert_eq!(settings.git_author_email, "custom@example.com");
    Ok(())
}

#[test]
fn settings_from_lookup_blank_overrides_fall_back() {
    let lookup = make_lookup(&[
        ("MCP_ALLOWED_HOSTS", " , , "),
        ("MCP_ALLOWED_ORIGINS", ""),
        ("GIT_AUTHOR_NAME", ""),
        ("GIT_AUTHOR_EMAIL", ""),
    ]);
    let settings = Settings::from_lookup(lookup, Path::new("/tmp"));
    assert_eq!(settings.mcp_allowed_hosts.len(), 2);
    assert_eq!(settings.mcp_allowed_origins.len(), 2);
    assert_eq!(settings.git_author_name, DEFAULT_GIT_AUTHOR_NAME);
    assert_eq!(settings.git_author_email, DEFAULT_GIT_AUTHOR_EMAIL);
}

#[test]
fn settings_oauth_env_and_ttl_validation() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("state").join("oauth.db");
    let db_str = db_path.to_string_lossy().into_owned();

    let s1 = Settings::from_lookup(
        make_lookup(&[
            ("API_TOKEN", "static-tok"),
            ("OAUTH_ISSUER_URL", "https://mcp.example.com/"),
            ("OAUTH_ADMIN_PASSWORD", ""),
            ("OAUTH_DB_PATH", &db_str),
            ("OAUTH_ACCESS_TOKEN_TTL", "1800"),
            ("OAUTH_REFRESH_TOKEN_TTL", "not-an-int"),
        ]),
        tmp.path(),
    );
    assert!(s1.oauth_enabled());
    assert!(s1.oauth_is_https());
    assert_eq!(s1.oauth_issuer_url, "https://mcp.example.com");
    assert_eq!(s1.oauth_resource_url(), "https://mcp.example.com/mcp");
    assert_eq!(s1.oauth_secret(), "static-tok");
    assert_eq!(s1.oauth_db_path, db_path);
    assert_eq!(s1.oauth_access_token_ttl, 1800);
    assert_eq!(s1.oauth_refresh_token_ttl, DEFAULT_OAUTH_REFRESH_TOKEN_TTL);

    let s2 = Settings::from_lookup(
        make_lookup(&[
            ("API_TOKEN", "static-tok"),
            ("OAUTH_ADMIN_PASSWORD", "dedicated-pass"),
            ("OAUTH_ACCESS_TOKEN_TTL", "0"),
            ("OAUTH_ALLOW_REGISTRATION", "false"),
            (
                "OAUTH_ALLOWED_REDIRECT_HOSTS",
                " OAuth-Redirect.GoogleUserContent.com , Claude.AI , ",
            ),
        ]),
        tmp.path(),
    );
    assert_eq!(s2.oauth_secret(), "dedicated-pass");
    assert_eq!(s2.oauth_access_token_ttl, DEFAULT_OAUTH_ACCESS_TOKEN_TTL);
    assert!(!s2.oauth_allow_registration);
    assert_eq!(
        s2.oauth_allowed_redirect_hosts,
        vec!["oauth-redirect.googleusercontent.com", "claude.ai"]
    );

    let s3 = Settings::from_lookup(
        make_lookup(&[("OAUTH_ALLOW_REGISTRATION", "   ")]),
        tmp.path(),
    );
    assert!(s3.oauth_allow_registration);
    Ok(())
}

#[test]
fn host_and_origin_wildcard_matching() {
    let hosts = vec![
        "127.0.0.1:*".to_owned(),
        "mcp.example.com".to_owned(),
        "[::1]:*".to_owned(),
    ];
    assert!(is_host_allowed("127.0.0.1:8001", &hosts));
    assert!(is_host_allowed("127.0.0.1", &hosts));
    assert!(is_host_allowed("MCP.EXAMPLE.COM", &hosts));
    assert!(is_host_allowed("[::1]:8001", &hosts));
    assert!(!is_host_allowed("127.0.0.1:abc", &hosts));
    assert!(!is_host_allowed("evil.example:8001", &hosts));
    assert!(!is_host_allowed("mcp.example.com:8001", &hosts));

    let origins = vec![
        "http://127.0.0.1:*".to_owned(),
        "https://mcp.example.com".to_owned(),
    ];
    assert!(is_origin_allowed("http://127.0.0.1:8001", &origins));
    assert!(is_origin_allowed("http://127.0.0.1", &origins));
    assert!(is_origin_allowed("https://mcp.example.com", &origins));
    assert!(is_origin_allowed("https://mcp.example.com:443", &origins));
    assert!(!is_origin_allowed("http://mcp.example.com", &origins));
    assert!(!is_origin_allowed("https://mcp.example.com:8443", &origins));
    assert!(!is_origin_allowed("https://evil.example", &origins));
    assert!(!is_origin_allowed("not-a-url", &origins));
}

#[cfg(unix)]
#[test]
fn docs_html_dir_preserves_existing_symlink_for_atomic_swaps()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let release1 = tmp.path().join("releases/1");
    fs::create_dir_all(&release1)?;
    let current = tmp.path().join("current");
    std::os::unix::fs::symlink("releases/1", &current)?;

    let current_str = current.to_string_lossy().into_owned();
    let settings =
        Settings::from_lookup(make_lookup(&[("DOCS_HTML_DIR", &current_str)]), tmp.path());
    assert_eq!(settings.docs_html_dir, Some(current));
    Ok(())
}
