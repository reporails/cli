"""npm / npx installs: detection, `ails update` hint and one-shot npx copies."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from reporails_cli.core.install.self_update import InstallMethod, detect_install_method
from reporails_cli.core.platform.config import bootstrap
from reporails_cli.interfaces.cli import commands as commands_module
from reporails_cli.interfaces.cli import install as install_module

pytestmark = [pytest.mark.unit, pytest.mark.subsys_cli_ux]


def test_npm_launch_selects_npm(monkeypatch):
    monkeypatch.setenv("AILS_LAUNCHER", "npm")
    assert detect_install_method(npm_launched=bootstrap.consume_npm_launch()) == InstallMethod.NPM


@pytest.mark.parametrize("launcher", ["", "npx", "pip", "NPM", "yarn"])
def test_other_launcher_values_fall_through(monkeypatch, launcher):
    monkeypatch.setenv("AILS_LAUNCHER", launcher)
    assert detect_install_method(npm_launched=bootstrap.consume_npm_launch()) != InstallMethod.NPM


def test_launcher_variable_is_consumed_once(monkeypatch):
    monkeypatch.setenv("AILS_LAUNCHER", "npm")
    assert bootstrap.consume_npm_launch() is True
    assert "AILS_LAUNCHER" not in os.environ
    assert bootstrap.consume_npm_launch() is True


_REAL_WHICH = shutil.which


@pytest.fixture
def two_folder_path(tmp_path, monkeypatch):
    """A PATH of two folders; `uv` resolves to a fake and runs nothing."""
    first, second = tmp_path / "proj" / "node_modules" / ".bin", tmp_path / "real" / "bin"
    first.mkdir(parents=True)
    second.mkdir(parents=True)
    monkeypatch.setenv("PATH", os.pathsep.join([str(first), str(second)]))

    def which(cmd, mode=os.F_OK | os.X_OK, path=None):
        return "/fake/uv" if cmd == "uv" and path is None else _REAL_WHICH(cmd, mode=mode, path=path)

    monkeypatch.setattr(install_module.shutil, "which", which)
    monkeypatch.setattr(install_module, "_uv_cache_dir", lambda uv: None)
    return first, second


def _stub(folder: Path) -> Path:
    exe = folder / "ails"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    return exe


def _no_install(monkeypatch) -> list[tuple[object, ...]]:
    ran: list[tuple[object, ...]] = []
    monkeypatch.setattr(
        install_module, "run_uv_tool", lambda *a, **k: ran.append(a) or subprocess.CompletedProcess(a, 0, "", "")
    )
    return ran


def test_update_prints_hint_and_runs_nothing(monkeypatch, capsys):
    monkeypatch.setenv("AILS_LAUNCHER", "npm")
    calls: list[object] = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append(a))
    assert commands_module._update_engine() == (True, False)
    out = " ".join(capsys.readouterr().out.split())
    assert "npm install -g @reporails/cli@latest" in out
    assert "unless a copy is installed" in out
    assert calls == []


def test_update_stops_when_uv_cannot_run(monkeypatch):
    monkeypatch.delenv("AILS_LAUNCHER", raising=False)
    monkeypatch.setattr(commands_module, "npm_update_hint", lambda method: None)
    monkeypatch.setattr(commands_module.shutil, "which", lambda cmd: "/fake/uv")
    calls: list[tuple[object, ...]] = []
    monkeypatch.setattr(commands_module, "run_uv_tool", lambda *a: calls.append(a))
    assert commands_module._update_engine() == (False, False)
    assert len(calls) == 1
