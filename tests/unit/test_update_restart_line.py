"""`ails update` tells the user to restart a running agent only when it installed something."""

from __future__ import annotations

import subprocess

import pytest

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
    assert commands_module._update_engine() is True
    assert _RESTART in " ".join(capsys.readouterr().out.split())


def test_a_current_engine_prints_no_restart_line(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    _uv_answers(monkeypatch, "Nothing to upgrade")
    assert commands_module._update_engine() is True
    assert _RESTART not in " ".join(capsys.readouterr().out.split())
