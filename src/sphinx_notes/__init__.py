"""Self-hosted Sphinx knowledge base with FastAPI, MCP v2, and Git."""

from sphinx_notes.app import create_app
from sphinx_notes.config import Settings

__all__ = ["Settings", "create_app"]
