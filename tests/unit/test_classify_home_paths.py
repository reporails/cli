"""A file discovery finds outside the scan root still classifies.

Discovery already expands `~` when it globs a home-rooted file_type pattern
(`agent_discovery._glob_external`, `_glob_directory_entries`) — the auto-memory
notes under `~/.claude/projects/<id>/memory/`, the user-scope `~/.claude/CLAUDE.md`,
and another agent's home file all land in the file list the classifier receives.
Classification matched the raw `~` pattern against the file's absolute path
without expanding it, so every one of these discovered files fell through
every `file_type` and reached the wire untyped (`generic`). These tests
demonstrate the classifier now types them; a project-rooted file's
classification is unchanged.
"""

from __future__ import annotations

from pathlib import Path

import pytest



@pytest.fixture
def home(monkeypatch, tmp_path) -> Path:
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.setenv("USERPROFILE", str(home_dir))  # Path.home() reads USERPROFILE on Windows
    return home_dir
