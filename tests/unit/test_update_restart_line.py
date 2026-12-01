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


def test_a_newer_engine_installed_prints_the_restart_line(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    _uv_answers(monkeypatch, "Updated reporails-cli v0.6.9 -> v0.6.10")
    assert commands_module._update_engine() == (True, True)
    assert _RESTART not in " ".join(capsys.readouterr().out.split())


def test_a_current_engine_prints_no_restart_line(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    _uv_answers(monkeypatch, "Nothing to upgrade")
    assert commands_module._update_engine() == (True, False)
    assert _RESTART not in " ".join(capsys.readouterr().out.split())


def _update_output(monkeypatch: pytest.MonkeyPatch, stdout: str) -> list[str]:
    from reporails_cli.interfaces.cli import install as install_module
    from reporails_cli.interfaces.cli.main import app

    _uv_answers(monkeypatch, stdout)
    monkeypatch.setattr(install_module, "refresh_agent_plugins", lambda: commands_module.console.print("refreshed"))
    result = CliRunner(env={"COLUMNS": "200"}).invoke(app, ["update"])
    assert result.exit_code == 0, result.output
    return [line for line in result.output.splitlines() if line.strip()]


def test_the_restart_line_is_the_last_line_after_the_plugin_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    lines = _update_output(monkeypatch, "Updated reporails-cli v0.6.9 -> v0.6.10")
    assert lines.index("refreshed") < next(i for i, line in enumerate(lines) if _RESTART in line)
    assert _RESTART in lines[-1]


def test_a_current_engine_ends_without_the_restart_line(monkeypatch: pytest.MonkeyPatch) -> None:
    lines = _update_output(monkeypatch, "Nothing to upgrade")
    assert lines[-1] == "refreshed"
