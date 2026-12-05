"""Runtime configuration for the Sphinx Notes service."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MCP_ALLOWED_HOSTS: tuple[str, ...] = ("127.0.0.1:*", "localhost:*")
DEFAULT_MCP_ALLOWED_ORIGINS: tuple[str, ...] = (
    "http://127.0.0.1:*",
    "http://localhost:*",
)
DEFAULT_GIT_AUTHOR_NAME = "LLM Notes Bot"
DEFAULT_GIT_AUTHOR_EMAIL = "bot@localhost"


def _parse_csv_env(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    """Parse a comma-separated environment variable into a non-empty tuple."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    values = tuple(item.strip() for item in raw.split(",") if item.strip())
    return values or default


@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable application settings loaded from environment variables."""

    docs_dir: Path
    api_token: str = ""
    mcp_allowed_hosts: tuple[str, ...] = DEFAULT_MCP_ALLOWED_HOSTS
    mcp_allowed_origins: tuple[str, ...] = DEFAULT_MCP_ALLOWED_ORIGINS
    git_author_name: str = DEFAULT_GIT_AUTHOR_NAME
    git_author_email: str = DEFAULT_GIT_AUTHOR_EMAIL

    @classmethod
    def from_env(cls) -> Settings:
        """Build settings from the current process environment."""
        docs_dir = Path(os.environ.get("DOCS_DIR", "docs")).resolve()
        return cls(
            docs_dir=docs_dir,
            api_token=os.environ.get("API_TOKEN", ""),
            mcp_allowed_hosts=_parse_csv_env(
                "MCP_ALLOWED_HOSTS",
                DEFAULT_MCP_ALLOWED_HOSTS,
            ),
            mcp_allowed_origins=_parse_csv_env(
                "MCP_ALLOWED_ORIGINS",
                DEFAULT_MCP_ALLOWED_ORIGINS,
            ),
            git_author_name=(
                os.environ.get("GIT_AUTHOR_NAME", DEFAULT_GIT_AUTHOR_NAME)
                or DEFAULT_GIT_AUTHOR_NAME
            ),
            git_author_email=(
                os.environ.get("GIT_AUTHOR_EMAIL", DEFAULT_GIT_AUTHOR_EMAIL)
                or DEFAULT_GIT_AUTHOR_EMAIL
            ),
        )
