"""The folder `ails check` runs in is the project root; a folder inside it is checked within that
project; a folder outside it is checked at itself, as `ails check` run inside it does. Nothing walks up
looking for `.git` or markers.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli.main import app

runner = CliRunner()

MAIN_FILE = "# Project\n\nRun `uv run pytest tests/` before every commit.\n\nNEVER edit files under `dist/`.\n"
NOTES = "# Notes\n\nThe release notes live here.\n"
RULE = "# Style\n\nUse four spaces for indentation.\n"


def _git_project(root: Path) -> Path:
    (root / ".git").mkdir(parents=True)
    return root


def _sample(root: Path, *, git: bool = True) -> Path:
    project = _git_project(root) if git else root
    project.mkdir(parents=True, exist_ok=True)
    (project / "CLAUDE.md").write_text(MAIN_FILE, encoding="utf-8")
    (project / ".claude" / "rules").mkdir(parents=True)
    (project / ".claude" / "rules" / "style.md").write_text(RULE, encoding="utf-8")
    (project / "README.md").write_text(NOTES, encoding="utf-8")
    (project / "docs").mkdir()
    (project / "docs" / "notes.md").write_text(NOTES, encoding="utf-8")
    return project


def _run(monkeypatch: pytest.MonkeyPatch, cwd: Path, *args: str) -> dict:
    monkeypatch.chdir(cwd)
    result = runner.invoke(app, ["check", *args, "-f", "json"])
    return json.loads(result.stdout)


def _outcome(data: dict) -> tuple[list[str], object, object]:
    return sorted(data["files"]), data.get("quality"), data.get("level")


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_default_agent_names_the_agent_in_the_standalone_notice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A configured `default_agent` pins the run like `--agent`: the notice names that agent."""
    project = _git_project(tmp_path / "proj")
    (project / "CLAUDE.md").write_text(MAIN_FILE, encoding="utf-8")
    (project / ".ails").mkdir()
    (project / ".ails" / "config.yml").write_text("default_agent: claude\n", encoding="utf-8")
    (project / "prompts").mkdir()
    (project / "prompts" / "review.md").write_text(NOTES, encoding="utf-8")
    monkeypatch.chdir(project)

    result = runner.invoke(app, ["check", "prompts/review.md", "-f", "json", "--offline"])

    assert "not loaded by Claude Code" in result.stderr, result.stderr
