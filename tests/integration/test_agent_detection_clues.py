"""`ails check` names an agent only from a clue that points at it, and says so when it cannot tell.

A folder holding only `AGENTS.md` (a name several agents read) is checked with the rules every
agent shares and the scorecard says the agent was not determined; the agent's own folder or a
project config naming it settles the agent.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli.main import app

runner = CliRunner()

AGENTS_MD = "# Project\n\nRun `uv run pytest` before committing.\nKeep modules under 300 lines.\n"
NOT_DETERMINED = "Agent: not determined"
POINTER = "--agent <name>"


def _write(project: Path, rel: str, text: str = AGENTS_MD) -> None:
    path = project / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _text(monkeypatch: pytest.MonkeyPatch, project: Path) -> str:
    monkeypatch.chdir(project)
    result = runner.invoke(app, ["check", "."])
    assert result.exit_code == 0, result.output
    return result.output


def _files(monkeypatch: pytest.MonkeyPatch, project: Path) -> dict:
    monkeypatch.chdir(project)
    result = runner.invoke(app, ["check", ".", "-f", "json"])
    assert result.exit_code == 0, result.output
    return json.loads(result.output).get("files") or {}


@pytest.mark.e2e
@pytest.mark.subsys_classify
@pytest.mark.requires_model
def test_a_claude_skills_folder_names_claude_and_a_bare_skills_folder_does_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    skill = "---\nname: fmt\ndescription: Formats Python files\n---\n\nRun `ruff format` on each changed file.\n"
    claude = tmp_path / "claude"
    _write(claude, ".claude/skills/fmt/SKILL.md", skill)
    bare = tmp_path / "bare"
    _write(bare, "skills/fmt/SKILL.md", skill)
    _write(bare, "AGENTS.md")

    assert "Agent: Claude" in _text(monkeypatch, claude)
    assert NOT_DETERMINED in _text(monkeypatch, bare)


EDITOR_SETTINGS = '{"editor.formatOnSave": false, "chat.tools.terminal.autoApprove": {"ls": true}}\n'
PERMISSION_RULES = {"CORE:G:0003", "CORE:G:0005"}


def _rules(files: dict, rel: str) -> set[str]:
    return {f["rule"] for f in files.get(rel, {}).get("findings", [])}
