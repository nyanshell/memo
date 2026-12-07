//! Shared test helpers for Sphinx Notes integration suites.

#![allow(dead_code)]

use std::error::Error;
use std::fs;
use std::path::Path;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response};
use git2::{Repository, Signature};
use http_body_util::BodyExt as _;
use serde_json::Value;
use tower::ServiceExt as _;

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// Initialize a temporary Sphinx docs Git repository using `git2`.
pub(crate) fn init_docs_repo(dir: &Path, with_commit: bool) -> TestResult {
    fs::create_dir_all(dir.join("notes"))?;
    fs::write(
        dir.join("conf.py"),
        "project = 'Notes'\nextensions = ['myst_parser', 'sphinx_rtd_theme']\n",
    )?;
    fs::write(dir.join("index.md"), "# Knowledge Base\n")?;
    fs::write(dir.join("notes/welcome.md"), "# Welcome\n\nInitial note.\n")?;

    let repo = Repository::init(dir)?;
    if with_commit {
        let mut index = repo.index()?;
        index.add_path(Path::new("conf.py"))?;
        index.add_path(Path::new("index.md"))?;
        index.add_path(Path::new("notes/welcome.md"))?;
        index.write()?;
        let tree_oid = index.write_tree()?;
        let tree = repo.find_tree(tree_oid)?;
        let sig = Signature::now("Test Bot", "test@localhost")?;
        repo.commit(Some("HEAD"), &sig, &sig, "init: test docs", &tree, &[])?;
    }
    Ok(())
}

/// Dispatch a single HTTP request through an Axum router without binding a port.
pub(crate) async fn send(app: &Router, request: Request<Body>) -> TestResult<Response<Body>> {
    let response = app.clone().oneshot(request).await?;
    Ok(response)
}

/// Read the full response body as bytes.
pub(crate) async fn body_bytes(response: Response<Body>) -> TestResult<Vec<u8>> {
    let collected = response.into_body().collect().await?;
    Ok(collected.to_bytes().to_vec())
}

/// Read the full response body as UTF-8 text.
pub(crate) async fn body_string(response: Response<Body>) -> TestResult<String> {
    let bytes = body_bytes(response).await?;
    Ok(String::from_utf8(bytes)?)
}

/// Parse a response body as JSON.
pub(crate) async fn body_json(response: Response<Body>) -> TestResult<Value> {
    let bytes = body_bytes(response).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Parse an MCP Streamable HTTP response (`application/json` or `text/event-stream`).
pub(crate) async fn parse_mcp_payload(response: Response<Body>) -> TestResult<Value> {
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let text = body_string(response).await?;
    if content_type.contains("text/event-stream") {
        for line in text.lines() {
            if let Some(raw) = line.strip_prefix("data:") {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return Ok(serde_json::from_str(trimmed)?);
                }
            }
        }
        return Err(format!("No SSE data frame in body: {text:?}").into());
    }
    Ok(serde_json::from_str(&text)?)
}
