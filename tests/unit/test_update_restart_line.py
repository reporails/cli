"""`ails update` tells the user to restart a running agent only when it installed something."""

from __future__ import annotations

import subprocess

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli import commands as commands_module

pytestmark = [pytest.mark.unit, pytest.mark.subsys_cli_ux]

_RESTART = "Restart your agent (or its MCP connection)"


def _uv_answers(monkeypatch: pytest.MonkeyPatch, stdout: str) -> None:
    monkeypatch.delenv("AILS_LAUNCHER", raising=False)
    monkeypatch.setattr(commands_module, "npm_update_hint", lambda method: None)
    monkeypatch.setattr(commands_module.shutil, "which", lambda cmd: "/fake/uv")
    monkeypatch.setattr(
        commands_module, "run_uv_tool", lambda *a: subprocess.CompletedProcess(a, 0, stdout=stdout, stderr="")
    )


def _update_output(monkeypatch: pytest.MonkeyPatch, stdout: str) -> list[str]:
    from reporails_cli.interfaces.cli import install as install_module
    from reporails_cli.interfaces.cli.main import app

    _uv_answers(monkeypatch, stdout)
    monkeypatch.setattr(install_module, "refresh_agent_plugins", lambda: commands_module.console.print("refreshed"))
    result = CliRunner(env={"COLUMNS": "200"}).invoke(app, ["update"])
    assert result.exit_code == 0, result.output
    return [line for line in result.output.splitlines() if line.strip()]
