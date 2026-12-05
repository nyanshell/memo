"""Unit tests for sphinx_notes.config."""

from __future__ import annotations

from pathlib import Path

import pytest

from sphinx_notes.config import (
    DEFAULT_GIT_AUTHOR_EMAIL,
    DEFAULT_GIT_AUTHOR_NAME,
    DEFAULT_MCP_ALLOWED_HOSTS,
    DEFAULT_MCP_ALLOWED_ORIGINS,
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
    ):
        monkeypatch.delenv(var, raising=False)

    settings = Settings.from_env()
    assert settings.docs_dir == (tmp_path / "docs").resolve()
    assert settings.api_token == ""
    assert settings.mcp_allowed_hosts == DEFAULT_MCP_ALLOWED_HOSTS
    assert settings.mcp_allowed_origins == DEFAULT_MCP_ALLOWED_ORIGINS
    assert settings.git_author_name == DEFAULT_GIT_AUTHOR_NAME
    assert settings.git_author_email == DEFAULT_GIT_AUTHOR_EMAIL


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
