"""Unit tests for the pure ASGI BearerAuthMiddleware."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from mcp.server.auth.provider import AccessToken
from starlette.types import Message, Receive, Scope, Send

from sphinx_notes.auth import BearerAuthMiddleware

TOKEN = "auth-unit-test-token"


async def _noop_receive() -> Message:
    return {"type": "http.request", "body": b"", "more_body": False}


def _http_scope(
    path: str,
    *,
    headers: list[tuple[bytes, bytes]] | None = None,
    include_raw_path: bool = True,
) -> Scope:
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "query_string": b"",
        "headers": headers or [],
    }
    if include_raw_path:
        scope["raw_path"] = path.encode("ascii")
    return scope


def test_non_http_scope_passes_through_untouched() -> None:
    seen: list[Scope] = []

    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        seen.append(scope)

    middleware = BearerAuthMiddleware(inner, api_token="")
    lifespan_scope: Scope = {"type": "lifespan"}

    async def dummy_send(message: Message) -> None:
        return None

    asyncio.run(middleware(lifespan_scope, _noop_receive, dummy_send))
    assert seen == [lifespan_scope]


def test_health_bypasses_auth_even_without_token() -> None:
    called = False

    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        nonlocal called
        called = True
        await send(
            {"type": "http.response.start", "status": 200, "headers": []}
        )
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = BearerAuthMiddleware(inner, api_token="")
    sent: list[Message] = []

    async def capture(message: Message) -> None:
        sent.append(message)

    asyncio.run(middleware(_http_scope("/health"), _noop_receive, capture))
    assert called is True
    assert sent[0]["status"] == 200


def test_missing_api_token_fails_closed_with_503() -> None:
    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        raise AssertionError("inner app should not be called")

    middleware = BearerAuthMiddleware(inner, api_token="")
    sent: list[Message] = []

    async def capture(message: Message) -> None:
        sent.append(message)

    asyncio.run(middleware(_http_scope("/notes"), _noop_receive, capture))
    assert sent[0]["status"] == 503


@pytest.mark.parametrize(
    "auth_header",
    [
        None,
        b"",
        b"Basic dXNlcjpwYXNz",
        b"Bearer wrong-token",
        b"Token auth-unit-test-token",
    ],
)
def test_invalid_bearer_header_returns_401(
    auth_header: bytes | None,
) -> None:
    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        raise AssertionError("inner app should not be called")

    middleware = BearerAuthMiddleware(inner, api_token=TOKEN)
    headers = (
        [(b"authorization", auth_header)] if auth_header is not None else []
    )
    sent: list[Message] = []

    async def capture(message: Message) -> None:
        sent.append(message)

    asyncio.run(
        middleware(
            _http_scope("/notes", headers=headers),
            _noop_receive,
            capture,
        ),
    )
    assert sent[0]["status"] == 401
    resp_headers = dict(sent[0]["headers"])
    assert resp_headers[b"www-authenticate"] == b"Bearer"


@pytest.mark.parametrize("include_raw_path", [True, False])
def test_mcp_path_normalized_and_case_insensitive_scheme(
    include_raw_path: bool,
) -> None:
    seen_scopes: list[Scope] = []

    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        seen_scopes.append(scope)
        await send(
            {"type": "http.response.start", "status": 200, "headers": []}
        )
        await send(
            {
                "type": "http.response.body",
                "body": b"chunk-1",
                "more_body": True,
            },
        )
        await send(
            {
                "type": "http.response.body",
                "body": b"chunk-2",
                "more_body": False,
            },
        )

    middleware = BearerAuthMiddleware(inner, api_token=TOKEN)
    sent: list[Message] = []

    async def capture(message: Message) -> None:
        sent.append(message)

    scope = _http_scope(
        "/mcp",
        headers=[(b"authorization", f"bearer {TOKEN}".encode("ascii"))],
        include_raw_path=include_raw_path,
    )
    asyncio.run(middleware(scope, _noop_receive, capture))

    assert len(seen_scopes) == 1
    assert seen_scopes[0]["path"] == "/mcp/"
    if include_raw_path:
        assert seen_scopes[0]["raw_path"] == b"/mcp/"
    else:
        assert "raw_path" not in seen_scopes[0]
    # Pure ASGI middleware preserves streaming chunks without buffering.
    body_chunks = [
        m["body"] for m in sent if m["type"] == "http.response.body"
    ]
    assert body_chunks == [b"chunk-1", b"chunk-2"]


def test_token_verifier_accepts_oauth_and_emits_resource_metadata() -> None:
    class _StubVerifier:
        async def verify_token(self, token: str) -> AccessToken | None:
            if token == "oauth-valid-token":
                return AccessToken(
                    token=token,
                    client_id="client-1",
                    scopes=["notes:read"],
                )
            return None

    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        await send(
            {"type": "http.response.start", "status": 200, "headers": []}
        )
        await send({"type": "http.response.body", "body": b"ok"})

    meta_url = (
        "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
    )
    middleware = BearerAuthMiddleware(
        inner,
        api_token="",
        token_verifier=_StubVerifier(),
        resource_metadata_url=meta_url,
    )

    denied: list[Message] = []

    async def capture_denied(message: Message) -> None:
        denied.append(message)

    asyncio.run(middleware(_http_scope("/mcp"), _noop_receive, capture_denied))
    assert denied[0]["status"] == 401
    www_auth = dict(denied[0]["headers"])[b"www-authenticate"].decode("ascii")
    assert f'resource_metadata="{meta_url}"' in www_auth

    allowed: list[Message] = []

    async def capture_allowed(message: Message) -> None:
        allowed.append(message)

    scope = _http_scope(
        "/mcp",
        headers=[(b"authorization", b"Bearer oauth-valid-token")],
    )
    asyncio.run(middleware(scope, _noop_receive, capture_allowed))
    assert allowed[0]["status"] == 200
