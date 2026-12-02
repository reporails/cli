"""A named file another agent loads is reported under an agent the project uses, when one of them loads it."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner


runner = CliRunner()


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A claude and codex project: CLAUDE.md for claude, AGENTS.md for codex."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    root = tmp_path / "proj"
    for folder in (".claude", ".codex"):
        (root / folder).mkdir(parents=True)
    (root / ".claude" / "settings.json").write_text("{}\n", encoding="utf-8")
    (root / ".codex" / "config.toml").write_text('model = "gpt-5"\n', encoding="utf-8")
    (root / "CLAUDE.md").write_text(
        "# Project\n\nUse `uv run pytest tests/` for every test run in this repository.\n", encoding="utf-8"
    )
    (root / "AGENTS.md").write_text(
        "# Notes\n\nRun `uv run ruff check src/` before every commit in this repository.\n", encoding="utf-8"
    )
    monkeypatch.chdir(root)
    return root
