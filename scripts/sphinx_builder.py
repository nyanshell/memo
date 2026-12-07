#!/usr/bin/env python3
"""Portless Sphinx HTML builder sidecar with atomic symlink swaps."""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import FrameType

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s sphinx-builder: %(message)s",
)
LOGGER = logging.getLogger("sphinx_builder")

IGNORED_DIRS = frozenset({".git", "_build", "__pycache__"})
IGNORED_SUFFIXES = (".swp", ".swo", ".tmp", "~")


def _should_watch(_change: object, raw_path: str) -> bool:
    path = Path(raw_path)
    if any(part in IGNORED_DIRS for part in path.parts):
        return False
    return not path.name.endswith(IGNORED_SUFFIXES)


def _prune_old_releases(releases_dir: Path, keep: int) -> None:
    if not releases_dir.is_dir():
        return
    entries = sorted(
        (p for p in releases_dir.iterdir() if p.is_dir()),
        key=lambda p: p.name,
        reverse=True,
    )
    for stale in entries[max(1, keep) :]:
        shutil.rmtree(stale, ignore_errors=True)


def build_once(
    docs_dir: Path,
    html_root: Path,
    doctrees_dir: Path,
    *,
    seq: int,
    keep_releases: int = 2,
) -> bool:
    """Run sphinx-build and atomically swap `<html_root>/current`."""
    releases_dir = html_root / "releases"
    releases_dir.mkdir(parents=True, exist_ok=True)
    doctrees_dir.mkdir(parents=True, exist_ok=True)

    release_name = f"{int(time.time() * 1000)}-{seq:06d}"
    release_dir = releases_dir / release_name
    cmd = [
        sys.executable,
        "-m",
        "sphinx",
        "-b",
        "html",
        "-d",
        str(doctrees_dir),
        str(docs_dir),
        str(release_dir),
    ]
    start = time.monotonic()
    result = subprocess.run(cmd, check=False)  # noqa: S603
    elapsed = time.monotonic() - start
    if result.returncode != 0:
        LOGGER.error(
            "sphinx-build failed (exit=%d, %.2fs)",
            result.returncode,
            elapsed,
        )
        shutil.rmtree(release_dir, ignore_errors=True)
        return False

    tmp_link = html_root / f".current.tmp.{os.getpid()}.{seq}"
    current_link = html_root / "current"
    if tmp_link.exists() or tmp_link.is_symlink():
        tmp_link.unlink()
    # Relative symlink stays valid across container and host mountpoints.
    os.symlink(f"releases/{release_name}", tmp_link)
    os.replace(tmp_link, current_link)
    _prune_old_releases(releases_dir, keep_releases)
    LOGGER.info("published %s in %.2fs", release_name, elapsed)
    return True


def main() -> int:
    """Build docs once and optionally watch `DOCS_DIR` for changes."""
    parser = argparse.ArgumentParser(description="Portless Sphinx builder")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Build once and exit instead of watching for changes",
    )
    args = parser.parse_args()

    docs_dir = Path(os.environ.get("DOCS_DIR", "/workspace/docs")).resolve()
    html_root = Path(os.environ.get("HTML_ROOT", "/workspace/html")).resolve()
    doctrees_dir = Path(
        os.environ.get("DOCTREES_DIR", "/tmp/sphinx-doctrees"),  # noqa: S108
    ).resolve()
    debounce_ms = int(os.environ.get("DEBOUNCE_MS", "400"))
    keep_releases = int(os.environ.get("KEEP_RELEASES", "2"))

    seq = 1
    ok = build_once(
        docs_dir,
        html_root,
        doctrees_dir,
        seq=seq,
        keep_releases=keep_releases,
    )
    if args.once:
        return 0 if ok else 1

    stop_event = threading.Event()

    def _handle_signal(signum: int, _frame: FrameType | None) -> None:
        LOGGER.info("received signal %d, stopping watcher", signum)
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    from watchfiles import watch

    LOGGER.info("watching %s for documentation changes", docs_dir)
    for changes in watch(
        docs_dir,
        watch_filter=_should_watch,
        debounce=debounce_ms,
        stop_event=stop_event,
    ):
        seq += 1
        LOGGER.info("detected %d change(s), rebuilding", len(changes))
        build_once(
            docs_dir,
            html_root,
            doctrees_dir,
            seq=seq,
            keep_releases=keep_releases,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
