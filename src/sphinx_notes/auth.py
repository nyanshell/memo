"""Pure ASGI Bearer-token authentication middleware (static + OAuth 2.1)."""

from __future__ import annotations

import secrets
from collections.abc import Collection

from fastapi.responses import JSONResponse
from mcp.server.auth.provider import TokenVerifier
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

DEFAULT_PUBLIC_PATHS: frozenset[str] = frozenset({"/health"})


class BearerAuthMiddleware:
    """Enforce Bearer auth without buffering SSE/Streamable HTTP streams.

    Supports both static ``API_TOKEN`` authentication and OAuth 2.1 access
    tokens via an optional ``TokenVerifier``. Also normalizes ``/mcp`` to
    ``/mcp/`` before routing so mounted MCP clients do not receive ``307
    Temporary Redirect`` responses.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        api_token: str,
        token_verifier: TokenVerifier | None = None,
        resource_metadata_url: str | None = None,
        public_paths: Collection[str] = DEFAULT_PUBLIC_PATHS,
    ) -> None:
        self._app = app
        self._api_token = api_token
        self._token_verifier = token_verifier
        self._resource_metadata_url = resource_metadata_url
        self._public_paths = frozenset(public_paths)

    def _www_authenticate_header(self) -> str:
        if self._resource_metadata_url:
            return (
                'Bearer error="invalid_token", '
                'error_description="Authentication required", '
                f'resource_metadata="{self._resource_metadata_url}"'
            )
        return "Bearer"

    async def _is_authorized(self, token: str) -> bool:
        if self._api_token and secrets.compare_digest(token, self._api_token):
            return True
        if self._token_verifier is not None:
            verified = await self._token_verifier.verify_token(token)
            return verified is not None
        return False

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
        if path in self._public_paths:
            await self._app(scope, receive, send)
            return

        if not self._api_token and self._token_verifier is None:
            response = JSONResponse(
                status_code=503,
                content={"detail": "API_TOKEN is not configured"},
            )
            await response(scope, receive, send)
            return

        headers = Headers(scope=scope)
        auth_header = headers.get("authorization", "")
        scheme, _, token = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not await self._is_authorized(token):
            response = JSONResponse(
                status_code=401,
                content={"detail": "Unauthorized"},
                headers={"WWW-Authenticate": self._www_authenticate_header()},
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
