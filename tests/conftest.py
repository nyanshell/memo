"""Shared pytest fixtures for sphinx_notes unit and integration tests."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest


def git_bin() -> str:
    """Return the resolved path to the git executable."""
    resolved = shutil.which("git")
    assert resolved is not None
    return resolved


def init_docs_repo(tmp_path: Path, *, with_commit: bool = True) -> Path:
    """Create an isolated temporary Git repository for Markdown notes."""
    docs_dir = tmp_path / "docs"
    notes_dir = docs_dir / "notes"
    notes_dir.mkdir(parents=True)
    (docs_dir / "index.md").write_text("# Knowledge Base\n", encoding="utf-8")
    (notes_dir / "welcome.md").write_text("# Welcome\n", encoding="utf-8")

    git = git_bin()
    env = {
        "GIT_AUTHOR_NAME": "LLM Notes Bot",
        "GIT_AUTHOR_EMAIL": "bot@localhost",
        "GIT_COMMITTER_NAME": "LLM Notes Bot",
        "GIT_COMMITTER_EMAIL": "bot@localhost",
        "PATH": "/usr/bin:/bin",
    }
    subprocess.run([git, "init"], cwd=docs_dir, env=env, check=True)
    if with_commit:
        subprocess.run(
            [git, "add", "index.md", "notes/welcome.md"],
            cwd=docs_dir,
            env=env,
            check=True,
        )
        subprocess.run(
            [git, "commit", "-m", "init: test repo"],
            cwd=docs_dir,
            env=env,
            check=True,
        )
    return docs_dir


@pytest.fixture
def docs_repo(tmp_path: Path) -> Path:
    """Provide an isolated temporary Git-backed docs directory."""
    return init_docs_repo(tmp_path, with_commit=True)
