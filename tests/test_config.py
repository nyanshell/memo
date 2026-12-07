"""Unit tests for sphinx_notes.config."""

from __future__ import annotations

from pathlib import Path

import pytest

from sphinx_notes.config import (
    DEFAULT_GIT_AUTHOR_EMAIL,
    DEFAULT_GIT_AUTHOR_NAME,
    DEFAULT_MCP_ALLOWED_HOSTS,
    DEFAULT_MCP_ALLOWED_ORIGINS,
    DEFAULT_OAUTH_ACCESS_TOKEN_TTL,
    DEFAULT_OAUTH_REFRESH_TOKEN_TTL,
    Settings,
)


def test_settings_from_env_defaults(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    for var in (
        "DOCS_DIR",
        "API_TOKEN",
        "MCP_ALLOWED_HOSTS",
        "MCP_ALLOWED_ORIGINS",
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "OAUTH_ISSUER_URL",
        "OAUTH_ADMIN_PASSWORD",
        "OAUTH_DB_PATH",
        "OAUTH_ACCESS_TOKEN_TTL",
        "OAUTH_REFRESH_TOKEN_TTL",
        "OAUTH_ALLOW_REGISTRATION",
        "OAUTH_ALLOWED_REDIRECT_HOSTS",
    ):
        monkeypatch.delenv(var, raising=False)

    settings = Settings.from_env()
    assert settings.docs_dir == (tmp_path / "docs").resolve()
    assert settings.api_token == ""
    assert settings.mcp_allowed_hosts == DEFAULT_MCP_ALLOWED_HOSTS
    assert settings.mcp_allowed_origins == DEFAULT_MCP_ALLOWED_ORIGINS
    assert settings.git_author_name == DEFAULT_GIT_AUTHOR_NAME
    assert settings.git_author_email == DEFAULT_GIT_AUTHOR_EMAIL
    assert settings.oauth_enabled is False
    assert settings.oauth_access_token_ttl == DEFAULT_OAUTH_ACCESS_TOKEN_TTL
    assert settings.oauth_refresh_token_ttl == DEFAULT_OAUTH_REFRESH_TOKEN_TTL
    assert settings.oauth_allow_registration is True
    assert settings.oauth_allowed_redirect_hosts == ()


def test_settings_from_env_custom_lan_values(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    custom_docs = tmp_path / "custom-docs"
    monkeypatch.setenv("DOCS_DIR", str(custom_docs))
    monkeypatch.setenv("API_TOKEN", "lan-secret-token")
    monkeypatch.setenv(
        "MCP_ALLOWED_HOSTS",
        " 127.0.0.1:* , 192.0.2.10:* , , notes.local:* ",
    )
    monkeypatch.setenv(
        "MCP_ALLOWED_ORIGINS",
        "http://192.0.2.10:*, http://notes.local:*",
    )
    monkeypatch.setenv("GIT_AUTHOR_NAME", "Custom Bot")
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", "custom@example.com")

    settings = Settings.from_env()
    assert settings.docs_dir == custom_docs.resolve()
    assert settings.api_token == "lan-secret-token"
    assert settings.mcp_allowed_hosts == (
        "127.0.0.1:*",
        "192.0.2.10:*",
        "notes.local:*",
    )
    assert settings.mcp_allowed_origins == (
        "http://192.0.2.10:*",
        "http://notes.local:*",
    )
    assert settings.git_author_name == "Custom Bot"
    assert settings.git_author_email == "custom@example.com"


def test_settings_from_env_blank_overrides_fall_back_to_defaults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", " , , ")
    monkeypatch.setenv("MCP_ALLOWED_ORIGINS", "")
    monkeypatch.setenv("GIT_AUTHOR_NAME", "")
    monkeypatch.setenv("GIT_AUTHOR_EMAIL", "")

    settings = Settings.from_env()
    assert settings.mcp_allowed_hosts == DEFAULT_MCP_ALLOWED_HOSTS
    assert settings.mcp_allowed_origins == DEFAULT_MCP_ALLOWED_ORIGINS
    assert settings.git_author_name == DEFAULT_GIT_AUTHOR_NAME
    assert settings.git_author_email == DEFAULT_GIT_AUTHOR_EMAIL


def test_settings_oauth_env_and_ttl_validation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "state" / "oauth.db"
    monkeypatch.setenv("API_TOKEN", "static-tok")
    monkeypatch.setenv("OAUTH_ISSUER_URL", "https://mcp.example.com/")
    monkeypatch.setenv("OAUTH_ADMIN_PASSWORD", "")
    monkeypatch.setenv("OAUTH_DB_PATH", str(db_file))
    monkeypatch.setenv("OAUTH_ACCESS_TOKEN_TTL", "1800")
    monkeypatch.setenv("OAUTH_REFRESH_TOKEN_TTL", "not-an-int")

    settings = Settings.from_env()
    assert settings.oauth_enabled is True
    assert settings.oauth_issuer_url == "https://mcp.example.com"
    assert settings.oauth_resource_url == "https://mcp.example.com/mcp"
    assert settings.oauth_secret == "static-tok"
    assert settings.oauth_db_path == db_file.resolve()
    assert settings.oauth_access_token_ttl == 1800
    assert settings.oauth_refresh_token_ttl == DEFAULT_OAUTH_REFRESH_TOKEN_TTL

    monkeypatch.setenv("OAUTH_ADMIN_PASSWORD", "dedicated-pass")
    monkeypatch.setenv("OAUTH_ACCESS_TOKEN_TTL", "0")
    monkeypatch.setenv("OAUTH_ALLOW_REGISTRATION", "false")
    monkeypatch.setenv(
        "OAUTH_ALLOWED_REDIRECT_HOSTS",
        " OAuth-Redirect.GoogleUserContent.com , , ",
    )
    settings_2 = Settings.from_env()
    assert settings_2.oauth_secret == "dedicated-pass"
    assert settings_2.oauth_access_token_ttl == DEFAULT_OAUTH_ACCESS_TOKEN_TTL
    assert settings_2.oauth_allow_registration is False
    assert settings_2.oauth_allowed_redirect_hosts == (
        "oauth-redirect.googleusercontent.com",
    )

    monkeypatch.setenv("OAUTH_ALLOW_REGISTRATION", "   ")
    assert Settings.from_env().oauth_allow_registration is True
