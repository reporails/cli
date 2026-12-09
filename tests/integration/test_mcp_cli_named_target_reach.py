"""A named file shows the findings of the files it reaches by link, on `ails check` and on MCP `validate` alike."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.adapters.git_ignore import git_check_ignore
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.cli.main import app
from reporails_cli.interfaces.mcp import server
from tests.fake_models import no_models

runner = CliRunner()


def _project(root: Path) -> Path:
    (root / ".git").mkdir(parents=True)
    (root / ".ails").mkdir()
    (root / ".ails" / "config.yml").write_text("generic_scanning: true\n", encoding="utf-8")
    (root / "CLAUDE.md").write_text(
        "# Project\n\nRun `uv run pytest` before every commit.\n\n"
        "For reviews follow [the review prompt](prompts/review.md).\n",
        encoding="utf-8",
    )
    (root / "prompts").mkdir()
    (root / "prompts" / "review.md").write_text(
        "# review prompt\n\nYou should probably try to check the code carefully.\nSee [notes](missing.md).\n",
        encoding="utf-8",
    )
    # Linked from nothing a target reaches: it must stay out of both replies.
    (root / "prompts" / "other.md").write_text("# other\n\nSee [gone](gone.md).\n", encoding="utf-8")
    return root


@pytest.mark.subsys_lint
@pytest.mark.subsys_mcp
@pytest.mark.subsys_plugin_ux
@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.module("src/reporails_cli/interfaces/mcp/server.py", "src/reporails_cli/core/pipeline/named_targets.py")
@pytest.mark.requires_model
def test_named_file_shows_its_linked_files_on_cli_and_mcp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AILS_OFFLINE", "1")
    monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")
    project = _project(tmp_path / "proj")
    cwd = os.getcwd()
    os.chdir(project)
    try:
        result = runner.invoke(app, ["check", "CLAUDE.md", "-f", "json", "--offline"])
        mcp = asyncio.run(
            server._run_validate(
                str(project), True, ["CLAUDE.md"], project, no_models(), run=RunContext(git_check_ignore())
            )
        )
    finally:
        os.chdir(cwd)
    cli_files = set(json.loads(result.stdout)["files"])

    assert "prompts/review.md" in cli_files, cli_files
    assert "prompts/other.md" not in cli_files, cli_files
    assert set(mcp["files"]) == cli_files, (set(mcp["files"]), cli_files)
