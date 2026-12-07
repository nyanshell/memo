//! Integration tests for OAuth 2.1 + PKCE, consent security, lockdown, and
//! backward-compatibility with existing Python-created SQLite `oauth.db` files.

mod common;

use std::collections::HashMap;
use std::path::Path;

use axum::Router;
use axum::body::Body;
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{Method, Request, Response, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sphinx_notes::app::create_api_router;
use sphinx_notes::config::Settings;
use sphinx_notes::oauth::{CONSENT_PATH, hash_token};
use url::Url;

use common::{TestResult, body_json, body_string, init_docs_repo, parse_mcp_payload, send};

const STATIC_TOKEN: &str = "static-cli-token";
const ADMIN_SECRET: &str = "owner-consent-password";
const ISSUER: &str = "https://mcp.example.com";
const REDIRECT_URI: &str = "https://oauth-redirect.googleusercontent.com/r/test-app";

fn pkce_pair(verifier: &str) -> (String, String) {
    let digest = Sha256::digest(verifier.as_bytes());
    (verifier.to_owned(), URL_SAFE_NO_PAD.encode(digest))
}

fn oauth_settings(
    docs_dir: &Path,
    db_path: &Path,
    api_token: &str,
    admin_password: &str,
    allow_registration: bool,
    allowed_redirect_hosts: Vec<String>,
) -> Settings {
    Settings {
        docs_dir: docs_dir.to_path_buf(),
        api_token: api_token.to_owned(),
        mcp_allowed_hosts: vec![
            "127.0.0.1:*".into(),
            "mcp.example.com".into(),
            "mcp.example.com:*".into(),
        ],
        mcp_allowed_origins: vec!["https://mcp.example.com".into()],
        oauth_issuer_url: ISSUER.to_owned(),
        oauth_admin_password: admin_password.to_owned(),
        oauth_db_path: db_path.to_path_buf(),
        oauth_access_token_ttl: 3600,
        oauth_refresh_token_ttl: 86_400,
        oauth_allow_registration: allow_registration,
        oauth_allowed_redirect_hosts: allowed_redirect_hosts,
        ..Settings::default()
    }
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for &(k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

fn query_map(raw_url: &str) -> TestResult<HashMap<String, String>> {
    let parsed = Url::parse(raw_url)?;
    Ok(parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect())
}

fn extract_hidden_field(html: &str, name: &str) -> TestResult<String> {
    let needle = format!("name=\"{name}\" value=\"");
    let start = html
        .find(&needle)
        .ok_or_else(|| format!("missing hidden field {name}"))?
        + needle.len();
    let rest = &html[start..];
    let end = rest.find('"').ok_or("unterminated hidden field quote")?;
    Ok(rest[..end].to_owned())
}

fn header_str<'a>(resp: &'a Response<Body>, name: &str) -> TestResult<&'a str> {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| format!("missing header {name}").into())
}

async fn post_form(
    app: &Router,
    uri: &str,
    pairs: &[(&str, &str)],
    extra_header: Option<(&str, &str)>,
) -> TestResult<Response<Body>> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("Content-Type", "application/x-www-form-urlencoded");
    if let Some((k, v)) = extra_header {
        builder = builder.header(k, v);
    }
    send(app, builder.body(Body::from(form_encode(pairs)))?).await
}

async fn bearer_get(app: &Router, uri: &str, token: &str) -> TestResult<StatusCode> {
    let res = send(
        app,
        Request::builder()
            .uri(uri)
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::empty())?,
    )
    .await?;
    Ok(res.status())
}

async fn register_client(app: &Router, redirect_uri: &str, auth_method: &str) -> TestResult<Value> {
    let res = send(
        app,
        Request::builder()
            .method(Method::POST)
            .uri("/register")
            .header("Content-Type", "application/json")
            .body(Body::from(
                json!({
                    "client_name": "Gemini Test Client",
                    "redirect_uris": [redirect_uri],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": auth_method,
                })
                .to_string(),
            ))?,
    )
    .await?;
    assert_eq!(res.status(), StatusCode::CREATED);
    body_json(res).await
}

struct ConsentSession {
    request_id: String,
    csrf_token: String,
    cookie_pair: String,
}

async fn start_consent_session(
    app: &Router,
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    state: &str,
) -> TestResult<ConsentSession> {
    let qs = form_encode(&[
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("state", state),
        ("resource", &format!("{ISSUER}/mcp")),
    ]);
    let auth_res = send(
        app,
        Request::builder()
            .uri(format!("/authorize?{qs}"))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(auth_res.status(), StatusCode::FOUND);
    let request_id = query_map(header_str(&auth_res, "location")?)?
        .remove("request_id")
        .ok_or("missing request_id")?;

    let form_res = send(
        app,
        Request::builder()
            .uri(format!("{CONSENT_PATH}?request_id={request_id}"))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(form_res.status(), StatusCode::OK);
    let csp = header_str(&form_res, "content-security-policy")?;
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("form-action"));
    assert_eq!(header_str(&form_res, "x-frame-options")?, "DENY");
    let set_cookie = form_res
        .headers()
        .get(SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .ok_or("missing CSRF cookie")?;
    assert!(set_cookie.contains("Secure"));
    let cookie_pair = set_cookie
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned();
    let html = body_string(form_res).await?;
    assert!(html.contains("Gemini Test Client"));
    let csrf_token = extract_hidden_field(&html, "csrf_token")?;
    Ok(ConsentSession {
        request_id,
        csrf_token,
        cookie_pair,
    })
}

async fn complete_pkce_flow(
    app: &Router,
    reg: &Value,
    verifier: &str,
    challenge: &str,
    state: &str,
) -> TestResult<Value> {
    let client_id = reg["client_id"].as_str().ok_or("client_id missing")?;
    let consent = start_consent_session(app, client_id, REDIRECT_URI, challenge, state).await?;
    let approve = post_form(
        app,
        CONSENT_PATH,
        &[
            ("request_id", &consent.request_id),
            ("csrf_token", &consent.csrf_token),
            ("action", "approve"),
            ("password", ADMIN_SECRET),
        ],
        Some((COOKIE.as_str(), &consent.cookie_pair)),
    )
    .await?;
    assert_eq!(approve.status(), StatusCode::FOUND);
    let cb = header_str(&approve, "location")?.to_owned();
    assert!(cb.starts_with(REDIRECT_URI));
    let cb_params = query_map(&cb)?;
    assert_eq!(cb_params.get("state").map(String::as_str), Some(state));
    let code = cb_params.get("code").ok_or("missing auth code")?;

    let mut pairs = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT_URI),
        ("client_id", client_id),
        ("code_verifier", verifier),
    ];
    if let Some(cs) = reg["client_secret"].as_str() {
        pairs.push(("client_secret", cs));
    }
    let token_res = post_form(app, "/token", &pairs, None).await?;
    assert_eq!(token_res.status(), StatusCode::OK);
    body_json(token_res).await
}

#[tokio::test]
async fn oauth_discovery_metadata_and_www_authenticate() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let docs_dir = tmp.path().join("docs");
    let db_path = tmp.path().join("oauth.db");
    init_docs_repo(&docs_dir, true)?;
    let app = create_api_router(oauth_settings(
        &docs_dir,
        &db_path,
        STATIC_TOKEN,
        ADMIN_SECRET,
        true,
        Vec::new(),
    ))?;

    let unauth = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("Host", "mcp.example.com")
            .body(Body::from("{}"))?,
    )
    .await?;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert!(header_str(&unauth, "www-authenticate")?.contains(&format!(
        "resource_metadata=\"{ISSUER}/.well-known/oauth-protected-resource/mcp\""
    )));

    for pr_path in [
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-protected-resource",
    ] {
        let res = send(&app, Request::builder().uri(pr_path).body(Body::empty())?).await?;
        assert_eq!(res.status(), StatusCode::OK);
        let meta = body_json(res).await?;
        assert_eq!(meta["resource"], format!("{ISSUER}/mcp"));
        assert_eq!(meta["authorization_servers"], json!([ISSUER]));
    }
    for as_path in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    ] {
        let res = send(&app, Request::builder().uri(as_path).body(Body::empty())?).await?;
        assert_eq!(res.status(), StatusCode::OK);
        let meta = body_json(res).await?;
        assert_eq!(meta["issuer"], ISSUER);
        assert_eq!(
            meta["authorization_endpoint"],
            format!("{ISSUER}/authorize")
        );
        assert_eq!(meta["token_endpoint"], format!("{ISSUER}/token"));
        assert_eq!(meta["registration_endpoint"], format!("{ISSUER}/register"));
        assert_eq!(meta["revocation_endpoint"], format!("{ISSUER}/revoke"));
        assert_eq!(meta["code_challenge_methods_supported"], json!(["S256"]));
    }
    Ok(())
}

async fn assert_oauth_mcp_initialize(app: &Router, access_token: &str) -> TestResult {
    let mcp_init = send(
        app,
        Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header("Host", "mcp.example.com")
            .header("Authorization", format!("Bearer {access_token}"))
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json")
            .body(Body::from(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": { "name": "gemini-web", "version": "1.0" }
                    }
                })
                .to_string(),
            ))?,
    )
    .await?;
    assert_eq!(mcp_init.status(), StatusCode::OK);
    assert!(parse_mcp_payload(mcp_init).await?.get("result").is_some());
    Ok(())
}

#[tokio::test]
async fn oauth_lifecycle_mcp_persistence_basic_refresh_and_revoke() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let docs_dir = tmp.path().join("docs");
    let db_path = tmp.path().join("oauth/oauth.db");
    init_docs_repo(&docs_dir, true)?;
    let settings = oauth_settings(
        &docs_dir,
        &db_path,
        STATIC_TOKEN,
        ADMIN_SECRET,
        true,
        Vec::new(),
    );
    let app = create_api_router(settings.clone())?;

    let reg = register_client(&app, REDIRECT_URI, "client_secret_post").await?;
    let (verifier, challenge) = pkce_pair("test-pkce-verifier-0123456789abcdef");
    let tokens = complete_pkce_flow(&app, &reg, &verifier, &challenge, "state-xyz").await?;
    let access_token = tokens["access_token"].as_str().ok_or("at")?.to_owned();
    let refresh_token = tokens["refresh_token"].as_str().ok_or("rt")?.to_owned();

    // Only SHA-256 digests are persisted in SQLite.
    {
        let conn = Connection::open(&db_path)?;
        let mut stmt = conn.prepare("SELECT token_hash FROM oauth_tokens")?;
        let hashes: Vec<String> = stmt
            .query_map([], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        assert!(hashes.contains(&hash_token(&access_token)));
        assert!(hashes.contains(&hash_token(&refresh_token)));
        assert!(!hashes.contains(&access_token));
    }

    assert_oauth_mcp_initialize(&app, &access_token).await?;
    assert_eq!(
        bearer_get(&app, "/notes", STATIC_TOKEN).await?,
        StatusCode::OK
    );

    // Simulate restart over the same SQLite database.
    let restarted = create_api_router(settings)?;
    assert_eq!(
        bearer_get(&restarted, "/notes", &access_token).await?,
        StatusCode::OK
    );

    // Refresh via HTTP Basic client auth (client_secret_basic) and rotate.
    let cid = reg["client_id"].as_str().ok_or("cid")?;
    let csec = reg["client_secret"].as_str().ok_or("csec")?;
    let basic = format!("Basic {}", BASE64_STD.encode(format!("{cid}:{csec}")));
    let refreshed = post_form(
        &restarted,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh_token),
        ],
        Some(("Authorization", &basic)),
    )
    .await?;
    assert_eq!(refreshed.status(), StatusCode::OK);
    let new_tokens = body_json(refreshed).await?;
    let new_access = new_tokens["access_token"].as_str().ok_or("na")?;
    assert_ne!(new_access, access_token);

    // Old refresh token replay fails.
    assert_eq!(
        post_form(
            &restarted,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &refresh_token),
                ("client_id", cid),
                ("client_secret", csec),
            ],
            None,
        )
        .await?
        .status(),
        StatusCode::BAD_REQUEST
    );

    // Revoke immediately blocks the access token.
    assert_eq!(
        post_form(
            &restarted,
            "/revoke",
            &[
                ("token", new_access),
                ("client_id", cid),
                ("client_secret", csec)
            ],
            None,
        )
        .await?
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        bearer_get(&restarted, "/notes", new_access).await?,
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

#[tokio::test]
async fn oauth_consent_csrf_wrong_password_and_deny() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let docs_dir = tmp.path().join("docs");
    let db_path = tmp.path().join("oauth.db");
    init_docs_repo(&docs_dir, true)?;
    let app = create_api_router(oauth_settings(
        &docs_dir,
        &db_path,
        STATIC_TOKEN,
        ADMIN_SECRET,
        true,
        Vec::new(),
    ))?;

    let reg = register_client(&app, REDIRECT_URI, "none").await?;
    let client_id = reg["client_id"].as_str().ok_or("cid")?;
    let (_, challenge) = pkce_pair("public-client-pkce-verifier-987654");

    assert_eq!(
        send(
            &app,
            Request::builder()
                .uri(format!("{CONSENT_PATH}?request_id=bad"))
                .body(Body::empty())?,
        )
        .await?
        .status(),
        StatusCode::BAD_REQUEST
    );

    let consent = start_consent_session(&app, client_id, REDIRECT_URI, &challenge, "d1").await?;
    let cookie_hdr = Some((COOKIE.as_str(), consent.cookie_pair.as_str()));

    let bad_csrf = post_form(
        &app,
        CONSENT_PATH,
        &[
            ("request_id", &consent.request_id),
            ("csrf_token", "wrong-csrf"),
            ("action", "approve"),
            ("password", ADMIN_SECRET),
        ],
        cookie_hdr,
    )
    .await?;
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    let bad_pw = post_form(
        &app,
        CONSENT_PATH,
        &[
            ("request_id", &consent.request_id),
            ("csrf_token", &consent.csrf_token),
            ("action", "approve"),
            ("password", "wrong-pw"),
        ],
        cookie_hdr,
    )
    .await?;
    assert_eq!(bad_pw.status(), StatusCode::UNAUTHORIZED);
    assert!(body_string(bad_pw).await?.contains("Invalid owner secret."));

    let deny = post_form(
        &app,
        CONSENT_PATH,
        &[
            ("request_id", &consent.request_id),
            ("csrf_token", &consent.csrf_token),
            ("action", "deny"),
            ("password", ""),
        ],
        cookie_hdr,
    )
    .await?;
    assert_eq!(deny.status(), StatusCode::FOUND);
    let qs = query_map(header_str(&deny, "location")?)?;
    assert_eq!(qs.get("error").map(String::as_str), Some("access_denied"));
    assert_eq!(qs.get("state").map(String::as_str), Some("d1"));
    Ok(())
}

#[tokio::test]
async fn oauth_pkce_failure_public_client_and_code_replay() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let docs_dir = tmp.path().join("docs");
    let db_path = tmp.path().join("oauth.db");
    init_docs_repo(&docs_dir, true)?;
    let app = create_api_router(oauth_settings(
        &docs_dir,
        &db_path,
        STATIC_TOKEN,
        ADMIN_SECRET,
        true,
        Vec::new(),
    ))?;

    let reg = register_client(&app, REDIRECT_URI, "none").await?;
    let client_id = reg["client_id"].as_str().ok_or("cid")?;
    let (verifier, challenge) = pkce_pair("public-client-pkce-verifier-987654");
    let consent = start_consent_session(&app, client_id, REDIRECT_URI, &challenge, "pkce").await?;
    let ok = post_form(
        &app,
        CONSENT_PATH,
        &[
            ("request_id", &consent.request_id),
            ("csrf_token", &consent.csrf_token),
            ("action", "approve"),
            ("password", ADMIN_SECRET),
        ],
        Some((COOKIE.as_str(), &consent.cookie_pair)),
    )
    .await?;
    let code = query_map(header_str(&ok, "location")?)?
        .remove("code")
        .ok_or("code")?;

    let bad_pkce = post_form(
        &app,
        "/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", client_id),
            ("code_verifier", "completely-wrong-verifier-value"),
        ],
        None,
    )
    .await?;
    assert_eq!(bad_pkce.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(bad_pkce).await?["error"], "invalid_grant");

    assert_eq!(
        post_form(
            &app,
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("client_id", client_id),
                ("code_verifier", &verifier),
            ],
            None,
        )
        .await?
        .status(),
        StatusCode::OK
    );

    assert_eq!(
        post_form(
            &app,
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT_URI),
                ("client_id", client_id),
                ("code_verifier", &verifier),
            ],
            None,
        )
        .await?
        .status(),
        StatusCode::BAD_REQUEST
    );
    Ok(())
}

#[tokio::test]
async fn oauth_consent_fails_closed_when_secret_unset() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let docs_dir = tmp.path().join("docs");
    let db_path = tmp.path().join("oauth.db");
    init_docs_repo(&docs_dir, true)?;
    let app = create_api_router(oauth_settings(
        &docs_dir,
        &db_path,
        "",
        "",
        true,
        Vec::new(),
    ))?;

    let reg = register_client(&app, REDIRECT_URI, "client_secret_post").await?;
    let (_, challenge) = pkce_pair("unset-secret-pkce-verifier-01234567");
    let consent = start_consent_session(
        &app,
        reg["client_id"].as_str().ok_or("cid")?,
        REDIRECT_URI,
        &challenge,
        "s0",
    )
    .await?;
    let res = post_form(
        &app,
        CONSENT_PATH,
        &[
            ("request_id", &consent.request_id),
            ("csrf_token", &consent.csrf_token),
            ("action", "approve"),
            ("password", "anything"),
        ],
        Some((COOKIE.as_str(), &consent.cookie_pair)),
    )
    .await?;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

async fn assert_registration_locked_down(locked: &Router) -> TestResult {
    let reg_res = send(
        locked,
        Request::builder()
            .method(Method::POST)
            .uri("/register")
            .header("Authorization", format!("Bearer {STATIC_TOKEN}"))
            .body(Body::from("{}"))?,
    )
    .await?;
    assert_eq!(reg_res.status(), StatusCode::NOT_FOUND);

    let meta = body_json(
        send(
            locked,
            Request::builder()
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())?,
        )
        .await?,
    )
    .await?;
    assert!(meta.get("registration_endpoint").is_none());
    Ok(())
}

#[tokio::test]
async fn oauth_lockdown_registration_and_redirect_host_allowlist() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let docs_dir = tmp.path().join("docs");
    let db_path = tmp.path().join("lockdown.db");
    init_docs_repo(&docs_dir, true)?;

    let strict_app = create_api_router(oauth_settings(
        &docs_dir,
        &db_path,
        STATIC_TOKEN,
        ADMIN_SECRET,
        true,
        vec![
            "oauth-redirect.googleusercontent.com".into(),
            "claude.ai".into(),
        ],
    ))?;

    let bad_reg = send(
        &strict_app,
        Request::builder()
            .method(Method::POST)
            .uri("/register")
            .header("Content-Type", "application/json")
            .body(Body::from(
                json!({
                    "client_name": "Untrusted",
                    "redirect_uris": ["https://evil.example.com/cb"],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"]
                })
                .to_string(),
            ))?,
    )
    .await?;
    assert_eq!(bad_reg.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_string(bad_reg).await?,
        r#"{"error":"invalid_redirect_uri","error_description":"Redirect URI host is not allowed"}"#
    );

    let reg = register_client(&strict_app, REDIRECT_URI, "client_secret_post").await?;
    let _claude = register_client(
        &strict_app,
        "https://claude.ai/api/mcp/auth_callback",
        "client_secret_post",
    )
    .await?;
    let (verifier, challenge) = pkce_pair("strict-host-pkce-verifier-01234567");
    let tokens = complete_pkce_flow(&strict_app, &reg, &verifier, &challenge, "s-ok").await?;

    let locked = create_api_router(oauth_settings(
        &docs_dir,
        &db_path,
        STATIC_TOKEN,
        ADMIN_SECRET,
        false,
        vec!["other-allowed.example.com".into()],
    ))?;
    assert_registration_locked_down(&locked).await?;

    let (_, c2) = pkce_pair("blocked-authorize-verifier-01234567");
    let blocked_qs = form_encode(&[
        ("client_id", reg["client_id"].as_str().ok_or("cid")?),
        ("redirect_uri", REDIRECT_URI),
        ("response_type", "code"),
        ("code_challenge", &c2),
        ("code_challenge_method", "S256"),
        ("state", "s-blocked"),
    ]);
    let blocked_auth = send(
        &locked,
        Request::builder()
            .uri(format!("/authorize?{blocked_qs}"))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(blocked_auth.status(), StatusCode::FOUND);
    assert_eq!(
        query_map(header_str(&blocked_auth, "location")?)?
            .get("error")
            .map(String::as_str),
        Some("invalid_request")
    );

    let refreshed = post_form(
        &locked,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            (
                "refresh_token",
                tokens["refresh_token"].as_str().ok_or("rt")?,
            ),
            ("client_id", reg["client_id"].as_str().ok_or("cid")?),
            ("client_secret", reg["client_secret"].as_str().ok_or("cs")?),
        ],
        None,
    )
    .await?;
    assert_eq!(refreshed.status(), StatusCode::OK);
    let tok = body_json(refreshed).await?["access_token"]
        .as_str()
        .ok_or("tok")?
        .to_owned();
    assert_eq!(bearer_get(&locked, "/notes", &tok).await?, StatusCode::OK);
    Ok(())
}

fn seed_python_oauth_db(db_path: &Path, legacy_access: &str, legacy_refresh: &str) -> TestResult {
    let conn = Connection::open(db_path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE oauth_clients (
             client_id TEXT PRIMARY KEY,
             metadata_json TEXT NOT NULL,
             created_at REAL NOT NULL
         );
         CREATE TABLE oauth_tokens (
             token_hash TEXT PRIMARY KEY,
             token_type TEXT NOT NULL,
             client_id TEXT NOT NULL,
             scopes_json TEXT NOT NULL,
             expires_at INTEGER NOT NULL,
             resource TEXT,
             subject TEXT
         );",
    )?;
    let python_client_json = json!({
        "client_id": "py-client-uuid",
        "client_secret": "py-client-secret",
        "client_id_issued_at": 1_765_000_000,
        "client_secret_expires_at": 0,
        "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
        "token_endpoint_auth_method": "client_secret_post",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": "notes:read notes:write",
        "client_name": "Claude",
        "software_id": "claude-web"
    })
    .to_string();
    conn.execute(
        "INSERT INTO oauth_clients (client_id, metadata_json, created_at)
         VALUES (?1, ?2, ?3)",
        params!["py-client-uuid", python_client_json, 1_765_000_000.0_f64],
    )?;
    conn.execute(
        "INSERT INTO oauth_tokens
         (token_hash, token_type, client_id, scopes_json, expires_at, resource, subject)
         VALUES (?1, 'access', 'py-client-uuid', '[\"notes:read\",\"notes:write\"]', 4102444800, ?2, 'owner')",
        params![hash_token(legacy_access), format!("{ISSUER}/mcp")],
    )?;
    conn.execute(
        "INSERT INTO oauth_tokens
         (token_hash, token_type, client_id, scopes_json, expires_at, resource, subject)
         VALUES (?1, 'refresh', 'py-client-uuid', '[\"notes:read\",\"notes:write\"]', 4102444800, ?2, 'owner')",
        params![hash_token(legacy_refresh), format!("{ISSUER}/mcp")],
    )?;
    Ok(())
}

#[tokio::test]
async fn oauth_sqlite_backward_compatible_with_python_rows() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let docs_dir = tmp.path().join("docs");
    let db_path = tmp.path().join("legacy_python.db");
    init_docs_repo(&docs_dir, true)?;

    let legacy_access = "python-minted-access-token-value";
    let legacy_refresh = "python-minted-refresh-token-value";
    seed_python_oauth_db(&db_path, legacy_access, legacy_refresh)?;

    let app = create_api_router(oauth_settings(
        &docs_dir,
        &db_path,
        STATIC_TOKEN,
        ADMIN_SECRET,
        false,
        vec!["claude.ai".into()],
    ))?;

    assert_eq!(
        bearer_get(&app, "/notes", legacy_access).await?,
        StatusCode::OK
    );

    let refreshed = post_form(
        &app,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", legacy_refresh),
            ("client_id", "py-client-uuid"),
            ("client_secret", "py-client-secret"),
        ],
        None,
    )
    .await?;
    assert_eq!(refreshed.status(), StatusCode::OK);
    let new_tok = body_json(refreshed).await?["access_token"]
        .as_str()
        .ok_or("new access")?
        .to_owned();
    assert_eq!(bearer_get(&app, "/notes", &new_tok).await?, StatusCode::OK);
    Ok(())
}
