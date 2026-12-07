//! Integration tests for REST API, Streamable HTTP MCP, and static docs server.

mod common;

use std::fs;
use std::path::Path;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use git2::Repository;
use serde_json::{Value, json};
use sphinx_notes::app::create_api_router;
use sphinx_notes::config::Settings;
use sphinx_notes::docs_server::create_docs_router;

use common::{TestResult, body_json, body_string, init_docs_repo, parse_mcp_payload, send};

const TEST_TOKEN: &str = "unit-test-bearer-token-value";

fn test_router(docs_dir: &Path) -> TestResult<Router> {
    let settings = Settings {
        docs_dir: docs_dir.to_path_buf(),
        api_token: TEST_TOKEN.to_owned(),
        mcp_allowed_hosts: vec!["127.0.0.1:*".into(), "localhost:*".into()],
        mcp_allowed_origins: vec!["http://127.0.0.1:*".into(), "http://localhost:*".into()],
        ..Settings::default()
    };
    Ok(create_api_router(settings)?)
}

fn authed_request(method: Method, uri: &str, body: Body) -> TestResult<Request<Body>> {
    Ok(Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", format!("Bearer {TEST_TOKEN}"))
        .header("Content-Type", "application/json")
        .body(body)?)
}

fn mcp_request(
    uri: &str,
    host: &str,
    origin: Option<&str>,
    session_id: Option<&str>,
    payload: &Value,
) -> TestResult<Request<Body>> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("Host", host)
        .header("Authorization", format!("Bearer {TEST_TOKEN}"))
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json");
    if let Some(orig) = origin {
        builder = builder.header("Origin", orig);
    }
    if let Some(sid) = session_id {
        builder = builder.header("mcp-session-id", sid);
    }
    Ok(builder.body(Body::from(serde_json::to_vec(payload)?))?)
}

struct McpClient<'a> {
    app: &'a Router,
    uri: &'a str,
    host: &'a str,
    origin: Option<&'a str>,
    session_id: String,
}

impl<'a> McpClient<'a> {
    async fn init(
        app: &'a Router,
        uri: &'a str,
        host: &'a str,
        origin: Option<&'a str>,
    ) -> TestResult<Self> {
        let init_payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "cargo-test", "version": "0.2.0" }
            }
        });
        let init_res = send(app, mcp_request(uri, host, origin, None, &init_payload)?).await?;
        assert_eq!(init_res.status(), StatusCode::OK);
        let session_id = init_res
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .ok_or("missing mcp-session-id header")?
            .to_owned();
        let parsed = parse_mcp_payload(init_res).await?;
        assert!(parsed.get("result").is_some(), "unexpected init: {parsed}");

        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let notif_res = send(
            app,
            mcp_request(uri, host, origin, Some(&session_id), &notif)?,
        )
        .await?;
        assert!(notif_res.status() == StatusCode::OK || notif_res.status() == StatusCode::ACCEPTED);
        Ok(Self {
            app,
            uri,
            host,
            origin,
            session_id,
        })
    }

    async fn call_tool(&self, id: u64, name: &str, arguments: Value) -> TestResult<Value> {
        let req_body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        });
        let res = send(
            self.app,
            mcp_request(
                self.uri,
                self.host,
                self.origin,
                Some(&self.session_id),
                &req_body,
            )?,
        )
        .await?;
        assert_eq!(res.status(), StatusCode::OK);
        let payload = parse_mcp_payload(res).await?;
        let result = payload
            .get("result")
            .ok_or_else(|| format!("missing result in {payload}"))?
            .clone();
        assert_ne!(
            result.get("isError").and_then(Value::as_bool),
            Some(true),
            "tool error: {result}"
        );
        Ok(result)
    }

    async fn list_tools(&self, id: u64) -> TestResult<Vec<String>> {
        let res = send(
            self.app,
            mcp_request(
                self.uri,
                self.host,
                self.origin,
                Some(&self.session_id),
                &json!({ "jsonrpc": "2.0", "id": id, "method": "tools/list", "params": {} }),
            )?,
        )
        .await?;
        assert_eq!(res.status(), StatusCode::OK);
        let payload = parse_mcp_payload(res).await?;
        let mut names: Vec<String> = payload["result"]["tools"]
            .as_array()
            .ok_or("tools array missing")?
            .iter()
            .filter_map(|t| t["name"].as_str().map(ToOwned::to_owned))
            .collect();
        names.sort();
        Ok(names)
    }
}

#[tokio::test]
async fn health_is_public_and_auth_fails_closed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let app = create_api_router(Settings {
        docs_dir: tmp.path().to_path_buf(),
        api_token: String::new(),
        ..Settings::default()
    })?;

    let health = send(&app, Request::builder().uri("/health").body(Body::empty())?).await?;
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(body_json(health).await?, json!({ "status": "ok" }));

    let notes = send(&app, Request::builder().uri("/notes").body(Body::empty())?).await?;
    assert_eq!(notes.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[tokio::test]
async fn auth_rejects_missing_and_wrong_tokens() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let app = test_router(tmp.path())?;

    let no_auth = send(&app, Request::builder().uri("/notes").body(Body::empty())?).await?;
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        no_auth
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer")
    );

    let wrong = send(
        &app,
        Request::builder()
            .uri("/notes")
            .header("Authorization", "Bearer wrong-token")
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    let case_insensitive = send(
        &app,
        Request::builder()
            .uri("/notes")
            .header("Authorization", format!("bearer {TEST_TOKEN}"))
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(case_insensitive.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn rest_crud_idempotency_and_error_codes() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let app = test_router(tmp.path())?;

    let listed = send(&app, authed_request(Method::GET, "/notes", Body::empty())?).await?;
    assert_eq!(listed.status(), StatusCode::OK);
    assert_eq!(
        body_json(listed).await?,
        json!({ "notes": ["index.md", "notes/welcome.md"] })
    );

    let write_res = send(
        &app,
        authed_request(
            Method::PUT,
            "/notes/notes/sample",
            Body::from(
                json!({ "content": "# Sample\n\nBody.\n", "message": "add sample" }).to_string(),
            ),
        )?,
    )
    .await?;
    assert_eq!(write_res.status(), StatusCode::OK);
    let write_body = body_json(write_res).await?;
    assert_eq!(write_body["path"], "notes/sample.md");
    assert_ne!(write_body["commit"], "no-change");

    // Unrelated unstaged file must not break no-change detection.
    fs::write(tmp.path().join("notes/unrelated.md"), "temp")?;
    let dup_res = send(
        &app,
        authed_request(
            Method::PUT,
            "/notes/notes/sample.md",
            Body::from(json!({ "content": "# Sample\n\nBody.\n", "message": "dup" }).to_string()),
        )?,
    )
    .await?;
    assert_eq!(dup_res.status(), StatusCode::OK);
    assert_eq!(body_json(dup_res).await?["commit"], "no-change");

    let read_res = send(
        &app,
        authed_request(Method::GET, "/notes/notes/sample", Body::empty())?,
    )
    .await?;
    assert_eq!(read_res.status(), StatusCode::OK);
    assert_eq!(
        body_json(read_res).await?,
        json!({ "path": "notes/sample.md", "content": "# Sample\n\nBody.\n" })
    );

    let del_res = send(
        &app,
        authed_request(
            Method::DELETE,
            "/notes/notes/sample.md?message=remove+sample",
            Body::empty(),
        )?,
    )
    .await?;
    assert_eq!(del_res.status(), StatusCode::OK);
    let del_body = body_json(del_res).await?;
    assert_eq!(del_body["deleted"], "notes/sample.md");
    assert_ne!(del_body["commit"], "no-change");

    assert_eq!(
        send(
            &app,
            authed_request(Method::GET, "/notes/notes/sample", Body::empty())?,
        )
        .await?
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            &app,
            authed_request(Method::DELETE, "/notes/notes/sample", Body::empty(),)?,
        )
        .await?
        .status(),
        StatusCode::NOT_FOUND
    );
    Ok(())
}

#[tokio::test]
async fn rest_endpoints_reject_unsafe_paths() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let app = test_router(tmp.path())?;

    for bad in [
        "%2e%2e/escape.md",
        ".git/config",
        "notes/.git/hook.md",
        "%20%20",
    ] {
        let uri = format!("/notes/{bad}");
        assert_eq!(
            send(&app, authed_request(Method::GET, &uri, Body::empty())?)
                .await?
                .status(),
            StatusCode::BAD_REQUEST,
            "GET {uri}"
        );
        assert_eq!(
            send(
                &app,
                authed_request(
                    Method::PUT,
                    &uri,
                    Body::from(json!({ "content": "blocked" }).to_string()),
                )?,
            )
            .await?
            .status(),
            StatusCode::BAD_REQUEST,
            "PUT {uri}"
        );
        assert_eq!(
            send(&app, authed_request(Method::DELETE, &uri, Body::empty())?)
                .await?
                .status(),
            StatusCode::BAD_REQUEST,
            "DELETE {uri}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn git_log_author_and_revert_via_rest() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let app = test_router(tmp.path())?;

    let write_res = send(
        &app,
        authed_request(
            Method::PUT,
            "/notes/notes/audit.md",
            Body::from(json!({ "content": "# Audit\n", "message": "add audit note" }).to_string()),
        )?,
    )
    .await?;
    assert_eq!(write_res.status(), StatusCode::OK);
    let commit_hash = body_json(write_res).await?["commit"]
        .as_str()
        .ok_or("missing commit hash")?
        .to_owned();

    // Confirm author identity via git2 directly.
    {
        let repo = Repository::open(tmp.path())?;
        let head = repo.head()?.peel_to_commit()?;
        assert_eq!(head.author().name()?, "LLM Notes Bot");
        assert_eq!(head.author().email()?, "bot@localhost");
    }

    let log_res = send(
        &app,
        authed_request(Method::GET, "/git/log?limit=5", Body::empty())?,
    )
    .await?;
    assert_eq!(log_res.status(), StatusCode::OK);
    let history = body_json(log_res).await?;
    assert_eq!(history["history"][0]["commit"], commit_hash);
    assert_eq!(history["history"][0]["message"], "add audit note");

    let bad_hash = send(
        &app,
        authed_request(
            Method::POST,
            "/git/revert",
            Body::from(json!({ "commit_hash": "not-a-hash!" }).to_string()),
        )?,
    )
    .await?;
    assert_eq!(bad_hash.status(), StatusCode::BAD_REQUEST);

    let missing_hash = send(
        &app,
        authed_request(
            Method::POST,
            "/git/revert",
            Body::from(json!({ "commit_hash": "deadbeef" }).to_string()),
        )?,
    )
    .await?;
    assert_eq!(missing_hash.status(), StatusCode::CONFLICT);

    let revert_res = send(
        &app,
        authed_request(
            Method::POST,
            "/git/revert",
            Body::from(json!({ "commit_hash": commit_hash }).to_string()),
        )?,
    )
    .await?;
    assert_eq!(revert_res.status(), StatusCode::OK);
    assert_eq!(body_json(revert_res).await?["reverted"], commit_hash);
    assert!(!tmp.path().join("notes/audit.md").exists());
    Ok(())
}

fn lan_router(docs_dir: &Path) -> TestResult<Router> {
    Ok(create_api_router(Settings {
        docs_dir: docs_dir.to_path_buf(),
        api_token: TEST_TOKEN.to_owned(),
        mcp_allowed_hosts: vec![
            "127.0.0.1:*".into(),
            "192.0.2.10:*".into(),
            "notes.local:*".into(),
        ],
        mcp_allowed_origins: vec!["http://127.0.0.1:*".into(), "http://192.0.2.10:*".into()],
        ..Settings::default()
    })?)
}

#[tokio::test]
async fn mcp_dns_rebinding_protection_and_trailing_slash() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let app = lan_router(tmp.path())?;

    let blocked_host = send(
        &app,
        mcp_request(
            "/mcp",
            "evil.example:8001",
            None,
            None,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
        )?,
    )
    .await?;
    assert_eq!(blocked_host.status(), StatusCode::MISDIRECTED_REQUEST);

    let blocked_origin = send(
        &app,
        mcp_request(
            "/mcp",
            "192.0.2.10:8001",
            Some("https://evil.example"),
            None,
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
        )?,
    )
    .await?;
    assert_eq!(blocked_origin.status(), StatusCode::FORBIDDEN);

    let slash = McpClient::init(
        &app,
        "/mcp/",
        "192.0.2.10:8001",
        Some("http://192.0.2.10:8001"),
    )
    .await?;
    assert_ne!(slash.session_id, "");
    Ok(())
}

#[tokio::test]
async fn mcp_sse_responses_omit_priming_retry_frames() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let app = test_router(tmp.path())?;
    let host = "127.0.0.1:8001";

    let init_res = send(
        &app,
        mcp_request(
            "/mcp",
            host,
            None,
            None,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "gemini-web", "version": "1.0" }
                }
            }),
        )?,
    )
    .await?;
    assert_eq!(init_res.status(), StatusCode::OK);
    let sid = init_res
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .ok_or("missing mcp-session-id")?
        .to_owned();
    let init_raw = body_string(init_res).await?;
    assert!(
        !init_raw.contains("retry:"),
        "unexpected retry frame in initialize SSE: {init_raw:?}"
    );
    assert!(
        !init_raw.lines().any(|line| line.trim() == "data:"),
        "unexpected empty priming data frame in initialize SSE: {init_raw:?}"
    );
    assert!(init_raw.contains("\"jsonrpc\":\"2.0\""));

    let notif = send(
        &app,
        mcp_request(
            "/mcp",
            host,
            None,
            Some(&sid),
            &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )?,
    )
    .await?;
    assert!(notif.status() == StatusCode::OK || notif.status() == StatusCode::ACCEPTED);

    let list_res = send(
        &app,
        mcp_request(
            "/mcp",
            host,
            None,
            Some(&sid),
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
        )?,
    )
    .await?;
    assert_eq!(list_res.status(), StatusCode::OK);
    let list_raw = body_string(list_res).await?;
    assert!(
        !list_raw.contains("retry:"),
        "unexpected retry frame in tools/list SSE: {list_raw:?}"
    );
    assert!(
        !list_raw.lines().any(|line| line.trim() == "data:"),
        "unexpected empty priming data frame in tools/list SSE: {list_raw:?}"
    );
    assert!(list_raw.contains("\"list_notes\""));
    Ok(())
}

#[tokio::test]
async fn mcp_tool_schemas_are_strict_and_accept_nullable_optional_args() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let app = test_router(tmp.path())?;
    let host = "127.0.0.1:8001";
    let mcp = McpClient::init(&app, "/mcp", host, None).await?;

    let list_res = send(
        &app,
        mcp_request(
            "/mcp",
            host,
            None,
            Some(&mcp.session_id),
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
        )?,
    )
    .await?;
    assert_eq!(list_res.status(), StatusCode::OK);
    let list_json = parse_mcp_payload(list_res).await?;
    let tools = list_json["result"]["tools"]
        .as_array()
        .ok_or("missing tools array")?;

    for tool in tools {
        let schema = &tool["inputSchema"];
        assert!(
            schema.get("$schema").is_none(),
            "tool {} must omit $schema, got {schema}",
            tool["name"]
        );
        if let Some(props) = schema["properties"].as_object() {
            for (prop_name, prop_schema) in props {
                assert!(
                    prop_schema["type"].is_string(),
                    "tool {} prop {prop_name} must use scalar type, got {prop_schema}",
                    tool["name"]
                );
                assert_ne!(
                    prop_schema.get("default"),
                    Some(&Value::Null),
                    "tool {} prop {prop_name} must not emit default=null",
                    tool["name"]
                );
                assert_ne!(
                    prop_schema.get("format").and_then(Value::as_str),
                    Some("uint"),
                    "tool {} prop {prop_name} must not emit non-standard format=uint",
                    tool["name"]
                );
            }
        }
    }

    let write_schema = tools
        .iter()
        .find(|t| t["name"] == "write_note")
        .ok_or("write_note missing")?;
    assert_eq!(
        write_schema["inputSchema"]["required"],
        json!(["path", "content"])
    );
    let history_schema = tools
        .iter()
        .find(|t| t["name"] == "git_history")
        .ok_or("git_history missing")?;
    assert_eq!(
        history_schema["inputSchema"]["properties"]["limit"]["default"],
        10
    );

    // Optional args must accept omitted, null, and empty values cleanly.
    for (id, args) in [
        (3, json!({ "path": "notes/opt.md", "content": "# A\n" })),
        (
            4,
            json!({ "path": "notes/opt.md", "content": "# B\n", "message": null }),
        ),
        (
            5,
            json!({ "path": "notes/opt.md", "content": "# C\n", "message": "" }),
        ),
    ] {
        mcp.call_tool(id, "write_note", args).await?;
    }
    mcp.call_tool(6, "git_history", json!({})).await?;
    mcp.call_tool(7, "git_history", json!({ "limit": null }))
        .await?;
    mcp.call_tool(
        8,
        "delete_note",
        json!({ "path": "notes/opt.md", "message": null }),
    )
    .await?;
    Ok(())
}

fn single_json_text<T: serde::de::DeserializeOwned>(result: &Value) -> TestResult<T> {
    let blocks = result["content"].as_array().ok_or("tool content missing")?;
    assert_eq!(blocks.len(), 1, "expected 1 content block, got {blocks:?}");
    let text = blocks[0]["text"].as_str().ok_or("tool text missing")?;
    Ok(serde_json::from_str(text)?)
}

#[tokio::test]
async fn mcp_all_six_tools_end_to_end() -> TestResult {
    let tmp = tempfile::tempdir()?;
    init_docs_repo(tmp.path(), true)?;
    let app = lan_router(tmp.path())?;
    let mcp = McpClient::init(
        &app,
        "/mcp",
        "192.0.2.10:8001",
        Some("http://192.0.2.10:8001"),
    )
    .await?;

    assert_eq!(
        mcp.list_tools(2).await?,
        vec![
            "delete_note",
            "git_history",
            "list_notes",
            "read_note",
            "rollback_commit",
            "write_note",
        ]
    );

    let write_res = mcp
        .call_tool(
            3,
            "write_note",
            json!({
                "path": "notes/via_mcp.md",
                "content": "# From MCP\n",
                "message": "mcp write"
            }),
        )
        .await?;
    let write_data: Value = single_json_text(&write_res)?;
    assert_eq!(write_data["path"], "notes/via_mcp.md");
    let write_commit = write_data["commit"]
        .as_str()
        .ok_or("write_commit missing")?
        .to_owned();

    let list_res = mcp.call_tool(4, "list_notes", json!({})).await?;
    let listed: Vec<String> = single_json_text(&list_res)?;
    assert!(listed.iter().any(|p| p == "index.md"));
    assert!(listed.iter().any(|p| p == "notes/via_mcp.md"));

    let read_res = mcp
        .call_tool(5, "read_note", json!({ "path": "notes/via_mcp.md" }))
        .await?;
    assert_eq!(read_res["content"][0]["text"], "# From MCP\n");

    let hist_res = mcp
        .call_tool(6, "git_history", json!({ "limit": 5 }))
        .await?;
    let hist_entries: Vec<Value> = single_json_text(&hist_res)?;
    assert!(
        hist_entries
            .iter()
            .any(|entry| entry["commit"].as_str() == Some(write_commit.as_str()))
    );

    let del_res = mcp
        .call_tool(
            7,
            "delete_note",
            json!({ "path": "notes/via_mcp.md", "message": "mcp delete" }),
        )
        .await?;
    let del_data: Value = single_json_text(&del_res)?;
    assert_eq!(del_data["deleted"], "notes/via_mcp.md");
    let del_commit = del_data["commit"]
        .as_str()
        .ok_or("del_commit missing")?
        .to_owned();

    let rb_res = mcp
        .call_tool(8, "rollback_commit", json!({ "commit_hash": del_commit }))
        .await?;
    let rb_data: Value = single_json_text(&rb_res)?;
    assert_eq!(rb_data["reverted"], del_commit);
    assert_eq!(
        send(
            &app,
            authed_request(Method::GET, "/notes/notes/via_mcp.md", Body::empty(),)?,
        )
        .await?
        .status(),
        StatusCode::OK
    );
    Ok(())
}

#[tokio::test]
async fn docs_server_handles_cold_start_503_and_atomic_symlink_swap() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let current = tmp.path().join("current");
    let app = create_docs_router(current.clone());

    // Health endpoint always returns 200 even before first Sphinx build finishes.
    let health = send(
        &app,
        Request::builder().uri("/_health").body(Body::empty())?,
    )
    .await?;
    assert_eq!(health.status(), StatusCode::OK);

    // Before `current` symlink exists, root returns 503 with Retry-After.
    let building = send(&app, Request::builder().uri("/").body(Body::empty())?).await?;
    assert_eq!(building.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        building
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok()),
        Some("2")
    );

    // First Sphinx release.
    let r1 = tmp.path().join("releases/1");
    fs::create_dir_all(&r1)?;
    fs::write(r1.join("index.html"), "<h1>Sphinx v1</h1>")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&r1, &current)?;

    let v1_res = send(&app, Request::builder().uri("/").body(Body::empty())?).await?;
    assert_eq!(v1_res.status(), StatusCode::OK);
    assert_eq!(
        v1_res
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(body_string(v1_res).await?.contains("Sphinx v1"));

    // Atomic symlink swap to release 2 followed by pruning release 1 keeps serving v2.
    let r2 = tmp.path().join("releases/2");
    fs::create_dir_all(&r2)?;
    fs::write(r2.join("index.html"), "<h1>Sphinx v2</h1>")?;
    let tmp_link = tmp.path().join(".current.next");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("releases/2", &tmp_link)?;
        fs::rename(&tmp_link, &current)?;
        fs::remove_dir_all(&r1)?;
    }

    let v2_res = send(&app, Request::builder().uri("/").body(Body::empty())?).await?;
    assert_eq!(v2_res.status(), StatusCode::OK);
    assert!(body_string(v2_res).await?.contains("Sphinx v2"));

    let missing = send(
        &app,
        Request::builder()
            .uri("/does-not-exist.html")
            .body(Body::empty())?,
    )
    .await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn docs_server_started_with_existing_symlink_survives_release_pruning() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let r1 = tmp.path().join("releases/1");
    fs::create_dir_all(&r1)?;
    fs::write(r1.join("index.html"), "<h1>Release 1</h1>")?;
    let current = tmp.path().join("current");
    std::os::unix::fs::symlink("releases/1", &current)?;

    // Simulate container restart on a persistent volume where `current` already exists.
    let current_str = current.to_string_lossy().into_owned();
    let settings = Settings::from_lookup(
        |key| (key == "DOCS_HTML_DIR").then(|| current_str.clone()),
        tmp.path(),
    );
    let html_dir = settings.docs_html_dir.ok_or("docs_html_dir missing")?;
    let app = create_docs_router(html_dir);

    let v1_res = send(&app, Request::builder().uri("/").body(Body::empty())?).await?;
    assert_eq!(v1_res.status(), StatusCode::OK);
    assert!(body_string(v1_res).await?.contains("Release 1"));

    // Publish release 2 and prune release 1 (matching sphinx_builder.py).
    let r2 = tmp.path().join("releases/2");
    fs::create_dir_all(&r2)?;
    fs::write(r2.join("index.html"), "<h1>Release 2</h1>")?;
    let tmp_link = tmp.path().join(".current.next");
    std::os::unix::fs::symlink("releases/2", &tmp_link)?;
    fs::rename(&tmp_link, &current)?;
    fs::remove_dir_all(&r1)?;

    let v2_res = send(&app, Request::builder().uri("/").body(Body::empty())?).await?;
    assert_eq!(v2_res.status(), StatusCode::OK);
    assert!(body_string(v2_res).await?.contains("Release 2"));
    Ok(())
}
