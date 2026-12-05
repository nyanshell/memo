"""Integration tests for FastAPI REST endpoints and MCP v2 Streamable HTTP."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from sphinx_notes import Settings, create_app
from tests.conftest import git_bin

TEST_TOKEN = "unit-test-bearer-token-value"
AUTH_HEADERS = {"Authorization": f"Bearer {TEST_TOKEN}"}
MCP_HEADERS = {
    **AUTH_HEADERS,
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def _parse_mcp_payload(response: httpx.Response) -> dict[str, Any]:
    content_type = response.headers.get("content-type", "")
    if "text/event-stream" in content_type:
        for line in response.text.splitlines():
            if line.startswith("data:"):
                raw = line.removeprefix("data:").strip()
                if raw:
                    return json.loads(raw)
        raise AssertionError(f"No SSE data frame in body: {response.text!r}")
    return response.json()


def _mcp_init_session(
    client: TestClient,
    *,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, str]:
    headers = {**MCP_HEADERS, **(extra_headers or {})}
    init_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "0.1.0"},
        },
    }
    init_res = client.post(
        "/mcp",
        headers=headers,
        json=init_req,
        follow_redirects=False,
    )
    assert init_res.status_code == 200
    session_id = init_res.headers.get("mcp-session-id")
    assert session_id
    assert "result" in _parse_mcp_payload(init_res)

    session_headers = {**headers, "mcp-session-id": session_id}
    notif_res = client.post(
        "/mcp",
        headers=session_headers,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        follow_redirects=False,
    )
    assert notif_res.status_code in (200, 202)
    return session_headers


def _mcp_call_tool(
    client: TestClient,
    session_headers: dict[str, str],
    request_id: int,
    name: str,
    arguments: dict[str, Any] | None = None,
) -> dict[str, Any]:
    res = client.post(
        "/mcp",
        headers=session_headers,
        json={
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        },
        follow_redirects=False,
    )
    assert res.status_code == 200
    payload = _parse_mcp_payload(res)
    assert not payload["result"].get("isError"), payload
    return payload["result"]


@pytest.fixture
def client(docs_repo: Path) -> Iterator[TestClient]:
    """Provide a TestClient bound to localhost with a configured token."""
    settings = Settings(
        docs_dir=docs_repo,
        api_token=TEST_TOKEN,
        mcp_allowed_hosts=("127.0.0.1:*", "localhost:*"),
        mcp_allowed_origins=("http://127.0.0.1:*", "http://localhost:*"),
    )
    app = create_app(settings)
    with TestClient(app, base_url="http://127.0.0.1:8001") as test_client:
        yield test_client


def test_health_is_public(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_auth_fails_closed_when_token_unset(docs_repo: Path) -> None:
    app = create_app(Settings(docs_dir=docs_repo, api_token=""))
    with TestClient(app, base_url="http://127.0.0.1:8001") as test_client:
        assert test_client.get("/health").status_code == 200
        assert test_client.get("/notes").status_code == 503


def test_auth_rejects_missing_or_wrong_token(client: TestClient) -> None:
    assert client.get("/notes").status_code == 401
    wrong = {"Authorization": "Bearer wrong-token"}
    assert client.get("/notes", headers=wrong).status_code == 401
    assert client.post("/mcp", headers=wrong, json={}).status_code == 401


def test_rest_crud_idempotency_and_error_codes(
    client: TestClient,
    docs_repo: Path,
) -> None:
    listed = client.get("/notes", headers=AUTH_HEADERS)
    assert listed.status_code == 200
    assert listed.json()["notes"] == ["index.md", "notes/welcome.md"]

    write_res = client.put(
        "/notes/notes/sample",
        headers=AUTH_HEADERS,
        json={"content": "# Sample\n\nBody.\n", "message": "add sample"},
    )
    assert write_res.status_code == 200
    body = write_res.json()
    assert body["path"] == "notes/sample.md"
    assert body["commit"] != "no-change"

    # Unrelated unstaged file must not break no-change detection.
    (docs_repo / "notes" / "unrelated.md").write_text("temp", encoding="utf-8")
    same_res = client.put(
        "/notes/notes/sample.md",
        headers=AUTH_HEADERS,
        json={"content": "# Sample\n\nBody.\n", "message": "duplicate"},
    )
    assert same_res.status_code == 200
    assert same_res.json()["commit"] == "no-change"

    read_res = client.get("/notes/notes/sample", headers=AUTH_HEADERS)
    assert read_res.status_code == 200
    assert read_res.json() == {
        "path": "notes/sample.md",
        "content": "# Sample\n\nBody.\n",
    }

    del_res = client.delete(
        "/notes/notes/sample.md",
        headers=AUTH_HEADERS,
        params={"message": "remove sample"},
    )
    assert del_res.status_code == 200
    assert del_res.json()["deleted"] == "notes/sample.md"
    assert del_res.json()["commit"] != "no-change"

    assert (
        client.get("/notes/notes/sample", headers=AUTH_HEADERS).status_code
        == 404
    )
    assert (
        client.delete("/notes/notes/sample", headers=AUTH_HEADERS).status_code
        == 404
    )


@pytest.mark.parametrize(
    "bad_path",
    [
        "%2e%2e/escape.md",
        ".git/config",
        "notes/.git/hook.md",
        "   ",
    ],
)
def test_rest_endpoints_reject_unsafe_paths(
    client: TestClient,
    bad_path: str,
) -> None:
    assert (
        client.get(f"/notes/{bad_path}", headers=AUTH_HEADERS).status_code
        == 400
    )
    assert (
        client.put(
            f"/notes/{bad_path}",
            headers=AUTH_HEADERS,
            json={"content": "blocked"},
        ).status_code
        == 400
    )
    assert (
        client.delete(f"/notes/{bad_path}", headers=AUTH_HEADERS).status_code
        == 400
    )


def test_git_log_author_and_revert(
    client: TestClient,
    docs_repo: Path,
) -> None:
    write_res = client.put(
        "/notes/notes/audit.md",
        headers=AUTH_HEADERS,
        json={"content": "# Audit\n", "message": "add audit note"},
    )
    assert write_res.status_code == 200
    commit_hash = write_res.json()["commit"]

    author = subprocess.run(
        [git_bin(), "log", "-n1", "--pretty=format:%an <%ae>"],
        cwd=docs_repo,
        capture_output=True,
        text=True,
        check=True,
    )
    assert author.stdout.strip() == "LLM Notes Bot <bot@localhost>"

    log_res = client.get("/git/log", headers=AUTH_HEADERS, params={"limit": 5})
    assert log_res.status_code == 200
    history = log_res.json()["history"]
    assert history[0]["commit"] == commit_hash
    assert history[0]["message"] == "add audit note"

    bad_hash = client.post(
        "/git/revert",
        headers=AUTH_HEADERS,
        json={"commit_hash": "not-a-hash!"},
    )
    assert bad_hash.status_code == 400

    missing_hash = client.post(
        "/git/revert",
        headers=AUTH_HEADERS,
        json={"commit_hash": "deadbeef"},
    )
    assert missing_hash.status_code == 409

    revert_res = client.post(
        "/git/revert",
        headers=AUTH_HEADERS,
        json={"commit_hash": commit_hash},
    )
    assert revert_res.status_code == 200
    assert revert_res.json()["reverted"] == commit_hash
    assert not (docs_repo / "notes" / "audit.md").exists()


def test_mcp_all_six_tools_and_host_allowlist(client: TestClient) -> None:
    # Disallowed Host header is blocked by MCP DNS rebinding protection.
    blocked = client.post(
        "/mcp",
        headers={**MCP_HEADERS, "Host": "evil.example:8001"},
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        follow_redirects=False,
    )
    assert blocked.status_code == 421

    session_headers = _mcp_init_session(client)

    tools_res = client.post(
        "/mcp",
        headers=session_headers,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        follow_redirects=False,
    )
    assert tools_res.status_code == 200
    tool_names = {
        tool["name"]
        for tool in _parse_mcp_payload(tools_res)["result"]["tools"]
    }
    assert tool_names == {
        "list_notes",
        "read_note",
        "write_note",
        "delete_note",
        "git_history",
        "rollback_commit",
    }

    write_result = _mcp_call_tool(
        client,
        session_headers,
        3,
        "write_note",
        {
            "path": "notes/via_mcp.md",
            "content": "# From MCP\n",
            "message": "mcp write",
        },
    )
    write_data = json.loads(write_result["content"][0]["text"])
    assert write_data["path"] == "notes/via_mcp.md"
    write_commit = write_data["commit"]

    list_result = _mcp_call_tool(client, session_headers, 4, "list_notes")
    listed_texts = [item["text"] for item in list_result["content"]]
    assert "notes/via_mcp.md" in listed_texts

    read_result = _mcp_call_tool(
        client,
        session_headers,
        5,
        "read_note",
        {"path": "notes/via_mcp.md"},
    )
    assert read_result["content"][0]["text"] == "# From MCP\n"

    history_result = _mcp_call_tool(
        client,
        session_headers,
        6,
        "git_history",
        {"limit": 5},
    )
    history_texts = [item["text"] for item in history_result["content"]]
    assert any(write_commit in entry for entry in history_texts)

    delete_result = _mcp_call_tool(
        client,
        session_headers,
        7,
        "delete_note",
        {"path": "notes/via_mcp.md", "message": "mcp delete"},
    )
    delete_data = json.loads(delete_result["content"][0]["text"])
    assert delete_data["deleted"] == "notes/via_mcp.md"

    # Roll back the deletion commit so the note is restored.
    rollback_result = _mcp_call_tool(
        client,
        session_headers,
        8,
        "rollback_commit",
        {"commit_hash": delete_data["commit"]},
    )
    rollback_data = json.loads(rollback_result["content"][0]["text"])
    assert rollback_data["reverted"] == delete_data["commit"]
    assert (
        client.get("/notes/notes/via_mcp.md", headers=AUTH_HEADERS).status_code
        == 200
    )


def test_mcp_custom_lan_host_allowlist(docs_repo: Path) -> None:
    lan_settings = Settings(
        docs_dir=docs_repo,
        api_token=TEST_TOKEN,
        mcp_allowed_hosts=("127.0.0.1:*", "192.0.2.10:*", "notes.local:*"),
        mcp_allowed_origins=("http://127.0.0.1:*", "http://192.0.2.10:*"),
    )
    app = create_app(lan_settings)
    with TestClient(app, base_url="http://192.0.2.10:8001") as lan_client:
        session_headers = _mcp_init_session(
            lan_client,
            extra_headers={"Origin": "http://192.0.2.10:8001"},
        )
        res = _mcp_call_tool(lan_client, session_headers, 2, "list_notes")
        listed_texts = [item["text"] for item in res["content"]]
        assert "notes/welcome.md" in listed_texts
