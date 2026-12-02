"""A home-rooted or memory-recall file reaches the wire with the registry's facts.

`_detect_file_activation` matched a `~`-rooted registry pattern (`~/.claude/CLAUDE.md`,
`~/.codex/AGENTS.md`) against the file's raw absolute path without expanding `~`, so
every discovered home file fell through to the `session_start`/`global`/`generic`
fallback instead of its real agent and type. It also never applied the memory
surface's index-vs-sibling split, so a memory note that is not `MEMORY.md` wired as
`session_start` instead of `on_demand`. These tests demonstrate both are fixed,
using the real bundled registry (`load_registry(RunContext())`), the same fixture the
path-filter SEAM tests in `test_inspect_path_key.py` use.
"""

from __future__ import annotations

from pathlib import Path

import pytest



def _write(path: Path, text: str) -> Path:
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
