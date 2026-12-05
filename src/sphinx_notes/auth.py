"""Pure ASGI Bearer-token authentication middleware."""

from __future__ import annotations

import secrets

from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send


class BearerAuthMiddleware:
    """Enforce Bearer auth without buffering SSE/Streamable HTTP streams.

    Also normalizes ``/mcp`` to ``/mcp/`` before routing so mounted MCP
    clients do not receive ``307 Temporary Redirect`` responses.
    """

    def __init__(self, app: ASGIApp, *, api_token: str) -> None:
        self._app = app
        self._api_token = api_token

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path == "/health":
            await self._app(scope, receive, send)
            return

        if not self._api_token:
            response = JSONResponse(
                status_code=503,
                content={"detail": "API_TOKEN is not configured"},
            )
            await response(scope, receive, send)
            return

        headers = Headers(scope=scope)
        auth_header = headers.get("authorization", "")
        scheme, _, token = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not secrets.compare_digest(
            token,
            self._api_token,
        ):
            response = JSONResponse(
                status_code=401,
                content={"detail": "Unauthorized"},
                headers={"WWW-Authenticate": "Bearer"},
            )
            await response(scope, receive, send)
            return

        if path == "/mcp":
            normalized_scope = dict(scope)
            normalized_scope["path"] = "/mcp/"
            if "raw_path" in normalized_scope:
                normalized_scope["raw_path"] = b"/mcp/"
            await self._app(normalized_scope, receive, send)
            return

        await self._app(scope, receive, send)
