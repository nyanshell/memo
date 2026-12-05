"""Unit tests for sphinx_notes.git_ops.NotesRepository."""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from pathlib import Path

import pytest

from sphinx_notes.config import Settings
from sphinx_notes.git_ops import MAX_HISTORY_LIMIT, NotesRepository
from tests.conftest import init_docs_repo


def _make_repo(docs_dir: Path) -> NotesRepository:
    return NotesRepository(Settings(docs_dir=docs_dir, api_token="tok"))


def test_docs_dir_property_and_list_notes(docs_repo: Path) -> None:
    repo = _make_repo(docs_repo)
    assert repo.docs_dir == docs_repo.resolve()
    assert repo.list_notes() == ["index.md", "notes/welcome.md"]


def test_resolve_note_path_normalizes_extension_and_nested_dirs(
    docs_repo: Path,
) -> None:
    repo = _make_repo(docs_repo)
    resolved = repo.resolve_note_path("notes/sub/item")
    assert resolved == (docs_repo / "notes" / "sub" / "item.md").resolve()
    assert repo.resolve_note_path("notes/sub/item.md") == resolved


@pytest.mark.parametrize(
    "bad_path",
    [
        "../escape.md",
        "notes/../../escape.md",
        "/etc/passwd",
        "\\abs\\path.md",
        ".git/config",
        "notes/.git/hook.md",
        "",
        "   ",
    ],
)
def test_resolve_note_path_rejects_unsafe_inputs(
    docs_repo: Path,
    bad_path: str,
) -> None:
    repo = _make_repo(docs_repo)
    with pytest.raises(ValueError, match="Invalid path"):
        repo.resolve_note_path(bad_path)


def test_missing_git_binary_raises_runtime_error(
    docs_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_repo(docs_repo)
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    with pytest.raises(RuntimeError, match="git executable not found"):
        repo.git_history()


def test_read_note_missing_raises_file_not_found(docs_repo: Path) -> None:
    repo = _make_repo(docs_repo)
    with pytest.raises(FileNotFoundError, match="Note not found"):
        repo.read_note("notes/does_not_exist.md")


def test_write_and_delete_dash_prefixed_filename_and_untracked_file(
    docs_repo: Path,
) -> None:
    repo = _make_repo(docs_repo)

    # Filenames beginning with '-' must be handled safely via '--' delimiter.
    created = asyncio.run(
        repo.write_note("notes/-leading-dash", "# Dash\n", "add dash note"),
    )
    assert created["path"] == "notes/-leading-dash.md"
    assert created["commit"] != "no-change"

    rel, content = repo.read_note("notes/-leading-dash")
    assert rel == "notes/-leading-dash.md"
    assert content == "# Dash\n"

    deleted = asyncio.run(repo.delete_note("notes/-leading-dash.md"))
    assert deleted["deleted"] == "notes/-leading-dash.md"
    assert deleted["commit"] != "no-change"

    # Deleting an untracked file removes it on disk and reports no-change.
    untracked = docs_repo / "notes" / "untracked.md"
    untracked.write_text("# Untracked\n", encoding="utf-8")
    del_untracked = asyncio.run(repo.delete_note("notes/untracked.md"))
    assert del_untracked == {
        "deleted": "notes/untracked.md",
        "commit": "no-change",
    }
    assert not untracked.exists()

    with pytest.raises(FileNotFoundError, match="Note not found"):
        asyncio.run(repo.delete_note("notes/untracked.md"))


def test_git_history_handles_unborn_repo_clamping_pipes_and_errors(
    tmp_path: Path,
) -> None:
    unborn_dir = init_docs_repo(tmp_path / "unborn", with_commit=False)
    unborn_repo = _make_repo(unborn_dir)
    assert unborn_repo.git_history() == []

    # Commit with '|' in subject must parse cleanly via maxsplit=2.
    res = asyncio.run(
        unborn_repo.write_note(
            "notes/pipe.md",
            "# Pipe\n",
            "docs: a | b | c",
        ),
    )
    assert res["commit"] != "no-change"
    history = unborn_repo.git_history(limit=0)
    assert len(history) == 1
    assert history[0]["message"] == "docs: a | b | c"

    # Limit above MAX_HISTORY_LIMIT is clamped cleanly without error.
    assert len(unborn_repo.git_history(limit=MAX_HISTORY_LIMIT + 100)) == 1

    # Non-git directory raises RuntimeError.
    non_git = tmp_path / "plain"
    non_git.mkdir()
    plain_repo = _make_repo(non_git)
    with pytest.raises(RuntimeError, match="Git log failed"):
        plain_repo.git_history()


def test_git_diff_unexpected_exit_code_raises(
    docs_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _make_repo(docs_repo)
    orig_run_git = repo._run_git

    def fake_run_git(
        args: list[str],
        *,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        if args[:1] == ["diff"]:
            return subprocess.CompletedProcess(
                args=args,
                returncode=2,
                stdout="",
                stderr="simulated diff failure",
            )
        return orig_run_git(args, check=check)

    monkeypatch.setattr(repo, "_run_git", fake_run_git)
    with pytest.raises(RuntimeError, match="git diff failed"):
        asyncio.run(repo.write_note("notes/err.md", "# Err\n"))


def test_rollback_conflict_aborts_cleanly(docs_repo: Path) -> None:
    repo = _make_repo(docs_repo)
    first = asyncio.run(
        repo.write_note("notes/conflict.md", "line 1\n", "v1"),
    )
    asyncio.run(
        repo.write_note("notes/conflict.md", "line 1 modified\n", "v2"),
    )

    with pytest.raises(RuntimeError, match="Git revert failed"):
        asyncio.run(repo.rollback_commit(first["commit"]))

    # Repo must not remain stuck in a half-reverted state.
    assert not (docs_repo / ".git" / "REVERT_HEAD").exists()
