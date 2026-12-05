"""Path validation and Git-backed Markdown note operations."""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import subprocess
from pathlib import Path

from sphinx_notes.config import Settings

COMMIT_RE = re.compile(r"^[0-9a-fA-F]{4,40}$")
MAX_HISTORY_LIMIT = 50


class NotesRepository:
    """Thread-safe and async-locked Git repository wrapper for notes."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._docs_dir = settings.docs_dir.resolve()
        self._lock = asyncio.Lock()

    @property
    def docs_dir(self) -> Path:
        """Return the resolved root directory for Markdown notes."""
        return self._docs_dir

    def _git_binary(self) -> str:
        git_bin = shutil.which("git")
        if git_bin is None:
            raise RuntimeError("git executable not found in PATH")
        return git_bin

    def _git_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["GIT_AUTHOR_NAME"] = self._settings.git_author_name
        env["GIT_AUTHOR_EMAIL"] = self._settings.git_author_email
        env["GIT_COMMITTER_NAME"] = self._settings.git_author_name
        env["GIT_COMMITTER_EMAIL"] = self._settings.git_author_email
        return env

    def _run_git(
        self,
        args: list[str],
        *,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [self._git_binary(), *args]
        # Invokes resolved git executable directly with shell=False.
        return subprocess.run(  # noqa: S603
            cmd,
            cwd=self._docs_dir,
            env=self._git_env(),
            capture_output=True,
            text=True,
            check=check,
        )

    def resolve_note_path(self, rel_path: str) -> Path:
        """Resolve and validate a relative Markdown path inside docs_dir."""
        cleaned = rel_path.strip()
        if not cleaned or cleaned.startswith(("/", "\\")):
            raise ValueError("Invalid path")
        if not cleaned.endswith(".md"):
            cleaned = f"{cleaned}.md"

        target = (self._docs_dir / cleaned).resolve()
        if not target.is_relative_to(self._docs_dir) or (
            target == self._docs_dir
        ):
            raise ValueError("Invalid path")

        rel_parts = target.relative_to(self._docs_dir).parts
        if any(part == ".git" for part in rel_parts):
            raise ValueError("Invalid path")

        return target

    def list_notes(self) -> list[str]:
        """List all Markdown notes relative to docs_dir."""
        return sorted(
            path.relative_to(self._docs_dir).as_posix()
            for path in self._docs_dir.rglob("*.md")
            if ".git" not in path.parts
        )

    def read_note(self, path: str) -> tuple[str, str]:
        """Read a note and return ``(normalized_rel_path, content)``."""
        target = self.resolve_note_path(path)
        if not target.is_file():
            raise FileNotFoundError(f"Note not found: {path}")
        rel = target.relative_to(self._docs_dir).as_posix()
        return rel, target.read_text(encoding="utf-8")

    def _commit_path_sync(self, rel_path: str, message: str) -> str:
        self._run_git(["add", "-A", "--", rel_path])
        diff = self._run_git(
            ["diff", "--cached", "--quiet", "--", rel_path],
            check=False,
        )
        if diff.returncode == 0:
            return "no-change"
        if diff.returncode != 1:
            detail = diff.stderr.strip() or f"exit code {diff.returncode}"
            raise RuntimeError(f"git diff failed: {detail}")

        self._run_git(["commit", "-m", message, "--", rel_path])
        rev = self._run_git(["rev-parse", "--short", "HEAD"])
        return rev.stdout.strip()

    def _write_and_commit_sync(
        self,
        target: Path,
        rel_path: str,
        content: str,
        message: str,
    ) -> str:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return self._commit_path_sync(rel_path, message)

    def _delete_and_commit_sync(
        self,
        target: Path,
        rel_path: str,
        raw_path: str,
        message: str,
    ) -> str:
        if not target.is_file():
            raise FileNotFoundError(f"Note not found: {raw_path}")
        tracked = self._run_git(
            ["ls-files", "--error-unmatch", "--", rel_path],
            check=False,
        )
        target.unlink()
        if tracked.returncode != 0:
            return "no-change"
        return self._commit_path_sync(rel_path, message)

    async def write_note(
        self,
        path: str,
        content: str,
        message: str | None = None,
    ) -> dict[str, str]:
        """Create or update a Markdown note and commit the change to Git."""
        target = self.resolve_note_path(path)
        rel = target.relative_to(self._docs_dir).as_posix()
        commit_message = message or f"update: {rel}"
        async with self._lock:
            commit_hash = await asyncio.to_thread(
                self._write_and_commit_sync,
                target,
                rel,
                content,
                commit_message,
            )
        return {"path": rel, "commit": commit_hash}

    async def delete_note(
        self,
        path: str,
        message: str | None = None,
    ) -> dict[str, str]:
        """Delete a Markdown note and commit the deletion to Git."""
        target = self.resolve_note_path(path)
        rel = target.relative_to(self._docs_dir).as_posix()
        commit_message = message or f"delete: {rel}"
        async with self._lock:
            commit_hash = await asyncio.to_thread(
                self._delete_and_commit_sync,
                target,
                rel,
                path,
                commit_message,
            )
        return {"deleted": rel, "commit": commit_hash}

    def git_history(self, limit: int = 10) -> list[dict[str, str]]:
        """Return recent Git commits for auditing or rollback."""
        safe_limit = max(1, min(limit, MAX_HISTORY_LIMIT))
        res = self._run_git(
            ["log", f"-n{safe_limit}", "--pretty=format:%h|%cs|%s"],
            check=False,
        )
        if res.returncode != 0:
            if "does not have any commits yet" in res.stderr:
                return []
            raise RuntimeError(f"Git log failed: {res.stderr.strip()}")

        entries: list[dict[str, str]] = []
        for line in res.stdout.splitlines():
            commit_hash, date, subject = line.split("|", 2)
            entries.append(
                {"commit": commit_hash, "date": date, "message": subject},
            )
        return entries

    def _revert_commit_sync(self, commit_hash: str) -> str:
        res = self._run_git(
            ["revert", "--no-edit", commit_hash],
            check=False,
        )
        if res.returncode != 0:
            self._run_git(["revert", "--abort"], check=False)
            raise RuntimeError(f"Git revert failed: {res.stderr.strip()}")
        rev = self._run_git(["rev-parse", "--short", "HEAD"])
        return rev.stdout.strip()

    async def rollback_commit(self, commit_hash: str) -> dict[str, str]:
        """Revert a specific Git commit by hash."""
        if not COMMIT_RE.fullmatch(commit_hash):
            raise ValueError("Invalid commit hash format")
        async with self._lock:
            new_commit = await asyncio.to_thread(
                self._revert_commit_sync,
                commit_hash,
            )
        return {"reverted": commit_hash, "new_commit": new_commit}
