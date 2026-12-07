"""FastAPI + MCP v2 application factory and ASGI entrypoint."""

from __future__ import annotations

import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from mcp.server.auth.routes import (
    build_resource_metadata_url,
    create_auth_routes,
    create_protected_resource_routes,
)
from mcp.server.auth.settings import (
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel
from starlette.routing import Route

from sphinx_notes.auth import DEFAULT_PUBLIC_PATHS, BearerAuthMiddleware
from sphinx_notes.config import Settings
from sphinx_notes.git_ops import NotesRepository
from sphinx_notes.oauth import (
    CONSENT_PATH,
    CSRF_COOKIE_NAME,
    OAUTH_SCOPES,
    PENDING_AUTH_TTL_SECONDS,
    SphinxOAuthProvider,
    render_consent_page,
)

# Omit form-action so Chromium allows multi-hop OAuth 302 redirect chains
# (e.g. consent -> oauth-redirect.googleusercontent.com -> gemini.google.com).
CONSENT_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
}


class NotePayload(BaseModel):
    """Request body for creating or updating a Markdown note."""

    content: str
    message: str | None = None


class RevertPayload(BaseModel):
    """Request body for reverting a specific Git commit."""

    commit_hash: str


def _mount_oauth_routes(
    app: FastAPI,
    settings: Settings,
    provider: SphinxOAuthProvider,
) -> tuple[str, frozenset[str]]:
    """Register OAuth 2.1 discovery, DCR, token, revocation, and consent."""
    auth_settings = AuthSettings(
        issuer_url=settings.oauth_issuer_url,  # type: ignore[arg-type]
        resource_server_url=settings.oauth_resource_url,  # type: ignore[arg-type]
        validate_token_resource=True,
        client_registration_options=ClientRegistrationOptions(
            enabled=settings.oauth_allow_registration,
            valid_scopes=list(OAUTH_SCOPES),
            default_scopes=list(OAUTH_SCOPES),
        ),
        revocation_options=RevocationOptions(enabled=True),
    )
    issuer_url = auth_settings.issuer_url
    resource_url = auth_settings.resource_server_url
    if resource_url is None:  # pragma: no cover
        raise ValueError("oauth_resource_url must be configured")
    metadata_url = str(build_resource_metadata_url(resource_url))
    is_https = issuer_url.scheme == "https"

    auth_routes = create_auth_routes(
        provider=provider,
        issuer_url=issuer_url,
        client_registration_options=auth_settings.client_registration_options,
        revocation_options=auth_settings.revocation_options,
    )
    protected_routes = create_protected_resource_routes(
        resource_url=resource_url,
        authorization_servers=[issuer_url],
        scopes_supported=list(OAUTH_SCOPES),
        resource_name="Sphinx Notes MCP",
    )

    # Alias RFC 8414 metadata at /.well-known/openid-configuration and expose
    # root /.well-known/oauth-protected-resource for broad client discovery.
    as_meta_route = auth_routes[0]
    pr_meta_route = protected_routes[0]
    extra_routes = [
        Route(
            "/.well-known/openid-configuration",
            endpoint=as_meta_route.app,
            methods=["GET", "OPTIONS"],
        ),
        Route(
            "/.well-known/oauth-protected-resource",
            endpoint=pr_meta_route.app,
            methods=["GET", "OPTIONS"],
        ),
    ]

    for route in (*auth_routes, *protected_routes, *extra_routes):
        app.router.routes.append(route)

    @app.get(CONSENT_PATH, response_class=HTMLResponse)
    def oauth_consent_form(request_id: str = "") -> HTMLResponse:
        pending = provider.get_pending_authorization(request_id)
        if pending is None:
            raise HTTPException(
                status_code=400,
                detail="Invalid or expired authorization request",
            )
        response = HTMLResponse(
            content=render_consent_page(pending),
            headers=CONSENT_HEADERS,
        )
        response.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=pending.csrf_token,
            max_age=PENDING_AUTH_TTL_SECONDS,
            httponly=True,
            samesite="lax",
            secure=is_https,
            path=CONSENT_PATH,
        )
        return response

    @app.post(CONSENT_PATH, response_model=None)
    async def oauth_consent_submit(
        request: Request,
    ) -> HTMLResponse | RedirectResponse:
        form = await request.form()
        request_id = str(form.get("request_id", ""))
        csrf_form = str(form.get("csrf_token", ""))
        action = str(form.get("action", ""))
        password = str(form.get("password", ""))
        csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME, "")

        pending = provider.get_pending_authorization(request_id)
        if pending is None:
            raise HTTPException(
                status_code=400,
                detail="Invalid or expired authorization request",
            )
        if not (
            csrf_form
            and csrf_cookie
            and secrets.compare_digest(csrf_form, pending.csrf_token)
            and secrets.compare_digest(csrf_cookie, pending.csrf_token)
        ):
            raise HTTPException(status_code=403, detail="Invalid CSRF token")

        if action == "deny":
            redirect_url = provider.complete_authorization(
                pending,
                approved=False,
            )
            resp = RedirectResponse(
                url=redirect_url,
                status_code=302,
                headers={"Cache-Control": "no-store"},
            )
            resp.delete_cookie(CSRF_COOKIE_NAME, path=CONSENT_PATH)
            return resp

        expected_secret = settings.oauth_secret
        if not expected_secret:
            raise HTTPException(
                status_code=503,
                detail="OAuth owner secret is not configured",
            )
        if action != "approve" or not secrets.compare_digest(
            password,
            expected_secret,
        ):
            return HTMLResponse(
                content=render_consent_page(
                    pending,
                    error_message="Invalid owner secret.",
                ),
                status_code=401,
                headers=CONSENT_HEADERS,
            )

        redirect_url = provider.complete_authorization(
            pending,
            approved=True,
        )
        resp = RedirectResponse(
            url=redirect_url,
            status_code=302,
            headers={"Cache-Control": "no-store"},
        )
        resp.delete_cookie(CSRF_COOKIE_NAME, path=CONSENT_PATH)
        return resp

    public_paths = DEFAULT_PUBLIC_PATHS | frozenset(
        {
            *(
                route.path
                for route in (*auth_routes, *protected_routes, *extra_routes)
            ),
            CONSENT_PATH,
        },
    )
    return metadata_url, public_paths


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI + MCP v2 ASGI application."""
    resolved = settings if settings is not None else Settings.from_env()
    repo = NotesRepository(resolved)
    mcp = MCPServer("sphinx-notes")

    @mcp.tool()
    def list_notes() -> list[str]:
        """List all Markdown notes in the repository."""
        return repo.list_notes()

    @mcp.tool()
    def read_note(path: str) -> str:
        """Read a Markdown note by relative path."""
        _, content = repo.read_note(path)
        return content

    @mcp.tool()
    async def write_note(
        path: str,
        content: str,
        message: str | None = None,
    ) -> dict[str, str]:
        """Create or update a Markdown note and commit the change to Git."""
        return await repo.write_note(path, content, message)

    @mcp.tool()
    async def delete_note(
        path: str,
        message: str | None = None,
    ) -> dict[str, str]:
        """Delete a Markdown note and commit the deletion to Git."""
        return await repo.delete_note(path, message)

    @mcp.tool()
    def git_history(limit: int = 10) -> list[dict[str, str]]:
        """Return recent Git commits for auditing or rollback."""
        return repo.git_history(limit)

    @mcp.tool()
    async def rollback_commit(commit_hash: str) -> dict[str, str]:
        """Revert a specific Git commit by hash."""
        return await repo.rollback_commit(commit_hash)

    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(resolved.mcp_allowed_hosts),
        allowed_origins=list(resolved.mcp_allowed_origins),
    )
    mcp_app = mcp.streamable_http_app(
        streamable_http_path="/",
        transport_security=transport_security,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async with mcp.session_manager.run():
            yield

    app = FastAPI(title="Sphinx Notes API", lifespan=lifespan)

    oauth_provider: SphinxOAuthProvider | None = None
    resource_metadata_url: str | None = None
    public_paths: frozenset[str] = DEFAULT_PUBLIC_PATHS
    if resolved.oauth_enabled:
        oauth_provider = SphinxOAuthProvider(
            db_path=resolved.oauth_db_path,
            resource_url=resolved.oauth_resource_url,
            issuer_url=resolved.oauth_issuer_url,
            access_token_ttl=resolved.oauth_access_token_ttl,
            refresh_token_ttl=resolved.oauth_refresh_token_ttl,
            allowed_redirect_hosts=resolved.oauth_allowed_redirect_hosts,
        )
        resource_metadata_url, public_paths = _mount_oauth_routes(
            app,
            resolved,
            oauth_provider,
        )

    app.add_middleware(
        BearerAuthMiddleware,
        api_token=resolved.api_token,
        token_verifier=oauth_provider,
        resource_metadata_url=resource_metadata_url,
        public_paths=public_paths,
    )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/notes")
    def api_list_notes() -> dict[str, list[str]]:
        return {"notes": repo.list_notes()}

    @app.get("/notes/{path:path}")
    def api_read_note(path: str) -> dict[str, str]:
        try:
            rel, content = repo.read_note(path)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"path": rel, "content": content}

    @app.put("/notes/{path:path}")
    async def api_write_note(
        path: str,
        payload: NotePayload,
    ) -> dict[str, str]:
        try:
            return await repo.write_note(
                path,
                payload.content,
                payload.message,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/notes/{path:path}")
    async def api_delete_note(
        path: str,
        message: str | None = None,
    ) -> dict[str, str]:
        try:
            return await repo.delete_note(path, message)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/git/log")
    def api_git_log(limit: int = 10) -> dict[str, list[dict[str, str]]]:
        return {"history": repo.git_history(limit)}

    @app.post("/git/revert")
    async def api_git_revert(payload: RevertPayload) -> dict[str, str]:
        try:
            return await repo.rollback_commit(payload.commit_hash)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    app.mount("/mcp", mcp_app)
    return app


app = create_app()
