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
DEFAULT_OAUTH_ACCESS_TOKEN_TTL = 3600
DEFAULT_OAUTH_REFRESH_TOKEN_TTL = 2_592_000


def _parse_csv_env(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    """Parse a comma-separated environment variable into a non-empty tuple."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    values = tuple(item.strip() for item in raw.split(",") if item.strip())
    return values or default


def _parse_optional_csv_env(name: str) -> tuple[str, ...]:
    """Parse an optional comma-separated environment variable."""
    raw = os.environ.get(name, "")
    return tuple(
        item.strip().lower() for item in raw.split(",") if item.strip()
    )


def _parse_bool_env(name: str, default: bool) -> bool:
    """Parse a boolean environment variable with a safe default."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_positive_int_env(name: str, default: int) -> int:
    """Parse a positive integer environment variable with safe fallback."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        parsed = int(raw)
    except ValueError:
        return default
    return parsed if parsed > 0 else default


@dataclass(frozen=True, slots=True)
class Settings:
    """Immutable application settings loaded from environment variables."""

    docs_dir: Path
    api_token: str = ""
    mcp_allowed_hosts: tuple[str, ...] = DEFAULT_MCP_ALLOWED_HOSTS
    mcp_allowed_origins: tuple[str, ...] = DEFAULT_MCP_ALLOWED_ORIGINS
    git_author_name: str = DEFAULT_GIT_AUTHOR_NAME
    git_author_email: str = DEFAULT_GIT_AUTHOR_EMAIL
    oauth_issuer_url: str = ""
    oauth_admin_password: str = ""
    oauth_db_path: Path = Path("data/oauth.db")
    oauth_access_token_ttl: int = DEFAULT_OAUTH_ACCESS_TOKEN_TTL
    oauth_refresh_token_ttl: int = DEFAULT_OAUTH_REFRESH_TOKEN_TTL
    oauth_allow_registration: bool = True
    oauth_allowed_redirect_hosts: tuple[str, ...] = ()

    @property
    def oauth_enabled(self) -> bool:
        """Return True when OAuth 2.1 issuer URL is configured."""
        return bool(self.oauth_issuer_url)

    @property
    def oauth_resource_url(self) -> str:
        """Return the canonical MCP resource URL for RFC 9728 / RFC 8707."""
        return f"{self.oauth_issuer_url.rstrip('/')}/mcp"

    @property
    def oauth_secret(self) -> str:
        """Return the secret checked on the OAuth owner consent screen."""
        return self.oauth_admin_password or self.api_token

    @classmethod
    def from_env(cls) -> Settings:
        """Build settings from the current process environment."""
        docs_dir = Path(os.environ.get("DOCS_DIR", "docs")).resolve()
        issuer = os.environ.get("OAUTH_ISSUER_URL", "").strip().rstrip("/")
        oauth_db = Path(
            os.environ.get("OAUTH_DB_PATH", "data/oauth.db"),
        ).resolve()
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
            oauth_issuer_url=issuer,
            oauth_admin_password=os.environ.get("OAUTH_ADMIN_PASSWORD", ""),
            oauth_db_path=oauth_db,
            oauth_access_token_ttl=_parse_positive_int_env(
                "OAUTH_ACCESS_TOKEN_TTL",
                DEFAULT_OAUTH_ACCESS_TOKEN_TTL,
            ),
            oauth_refresh_token_ttl=_parse_positive_int_env(
                "OAUTH_REFRESH_TOKEN_TTL",
                DEFAULT_OAUTH_REFRESH_TOKEN_TTL,
            ),
            oauth_allow_registration=_parse_bool_env(
                "OAUTH_ALLOW_REGISTRATION",
                default=True,
            ),
            oauth_allowed_redirect_hosts=_parse_optional_csv_env(
                "OAUTH_ALLOWED_REDIRECT_HOSTS",
            ),
        )
