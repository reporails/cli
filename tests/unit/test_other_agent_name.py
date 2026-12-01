"""A named file another agent loads is reported under an agent the project uses, when one of them loads it."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest import mock

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.adapters.git_ignore import git_check_ignore
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.cli.main import app
from reporails_cli.interfaces.mcp import server
from tests.fake_models import no_models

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


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_the_row_names_the_agent_of_the_project_that_loads_the_file(project: Path) -> None:
    result = runner.invoke(app, ["check", "AGENTS.md", "--agent", "claude", "-f", "json", "--offline"])

    assert json.loads(result.stdout)["not_evaluated"] == [
        {"kind": "file", "file": "AGENTS.md", "reason": "other_agent", "agent": "codex"}
    ]


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_the_text_tells_to_check_it_with_that_agent(project: Path) -> None:
    result = runner.invoke(app, ["check", "AGENTS.md", "--agent", "claude", "--offline"])

    assert "--agent codex" in result.output


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_mcp_names_the_same_agent(project: Path) -> None:
    (project / ".ails").mkdir()
    (project / ".ails" / "config.yml").write_text("default_agent: claude\n", encoding="utf-8")
    server.validate_states.clear()
    with mock.patch.object(server, "unserved_or_model_not_ready_error", lambda _run: None):
        payload = asyncio.run(
            server._run_validate(
                str(project / "AGENTS.md"), True, None, project, no_models(), run=RunContext(git_check_ignore())
            )
        )

    assert [row.get("agent") for row in payload["not_evaluated"]] == ["codex"]
