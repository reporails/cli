"""A location-pinned pattern anchors at the scan root, not the file's tail.

`PurePosixPath.match()` matches a relative pattern from the right: `.claude/CLAUDE.md`
also matched a deeper file like `pkg/.claude/CLAUDE.md`, because only the pattern's own
trailing components were compared. That let a nested project instruction file — which
should classify `child_instruction` / nested, loaded on demand for its own subtree —
win `main` / session_start / global instead, through a pattern that names a path other
than the one it actually sits on. A `~`-rooted pattern already resolves to an absolute
path before matching, and `PurePosixPath.match()` requires a whole-path match against
an absolute pattern, so it was already anchored; these tests pin that down alongside
the fix and cross-check every case against the mapper's own (already-anchored, fnmatch
based) registry match, so the two surfaces keep agreeing on a file's type and loading.
"""

from __future__ import annotations

from pathlib import Path

import pytest



def _write(path: Path, text: str = "# Instructions\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def home(monkeypatch, tmp_path) -> Path:
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.setenv("USERPROFILE", str(home_dir))  # Path.home() reads USERPROFILE on Windows
    return home_dir
