"""FastAPI + MCP v2 application factory and ASGI entrypoint."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel

from sphinx_notes.auth import BearerAuthMiddleware
from sphinx_notes.config import Settings
from sphinx_notes.git_ops import NotesRepository


class NotePayload(BaseModel):
    """Request body for creating or updating a Markdown note."""

    content: str
    message: str | None = None


class RevertPayload(BaseModel):
    """Request body for reverting a specific Git commit."""

    commit_hash: str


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
    app.add_middleware(BearerAuthMiddleware, api_token=resolved.api_token)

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
