"""Unit tests for `ails install` — the engine version pin and the per-agent
plugin commands it prints.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.adapters import programs as programs_module
from reporails_cli.interfaces.cli import install as install_module
from reporails_cli.interfaces.cli.main import app

_runner = CliRunner()

_CLAUDE_LIST_USER = "Installed plugins:\n\n  \u276f reporails@reporails\n    Version: 0.6.0\n    Scope: user\n"
_CLAUDE_LIST_BOTH = _CLAUDE_LIST_USER + "\n  \u276f reporails@reporails\n    Version: 0.6.0\n    Scope: project\n"
_CODEX_LIST = "PLUGIN  STATUS  VERSION\nreporails@reporails  installed, enabled  0.6.0\n"
_CLAUDE_MARKETS_OK = (
    "Configured marketplaces:\n\n  \u276f claude-plugins-official\n"
    "    Source: GitHub (anthropics/claude-plugins-official)\n\n"
    "  \u276f reporails\n    Source: GitHub (reporails/plugin)\n"
)
_CLAUDE_MARKETS_STALE = (
    "Configured marketplaces:\n\n  \u276f claude-plugins-official\n"
    "    Source: GitHub (anthropics/claude-plugins-official)\n\n"
    "  \u276f reporails\n    Source: Directory (/tmp/old-plugin-checkout)\n\n"
    "  \u276f other-market\n    Source: GitHub (someone/other-market)\n"
)
_CLAUDE_MARKETS_LOOKALIKE = (
    "Configured marketplaces:\n\n  \u276f other-market\n    Source: GitHub (someone/other-market)\n\n"
    "  \u276f mine\n    Source: Directory (/tmp/reporails-checkout)\n"
)
_CODEX_MARKETS_OK = "MARKETPLACE  ROOT\nreporails    /home/u/.codex/.tmp/marketplaces/reporails\n"


class _Runner:
    """Fake `subprocess.run`: records commands, answers by prefix."""

    def __init__(self, listing: dict[str, str] | None = None, fail: tuple[str, ...] = ()) -> None:
        self.calls: list[list[str]] = []
        self.kwargs: list[dict[str, Any]] = []
        self.listing = listing or {}
        self.fail = fail

    def __call__(self, cmd: list[str], **kwargs: Any) -> MagicMock:
        self.calls.append(cmd)
        self.kwargs.append(kwargs)
        result = MagicMock()
        result.returncode = 0
        result.stdout = ""
        result.stderr = ""
        joined = " ".join(cmd[1:])
        named = f"{cmd[0].rsplit('/', 1)[-1]} {joined}"
        if joined.endswith("list"):
            result.stdout = self.listing.get(named, self.listing.get(joined, ""))
        if any(joined.startswith(f) or named.startswith(f) for f in self.fail):
            result.returncode = 1
            result.stderr = "boom"
        return result

    def commands(self) -> list[str]:
        return [" ".join([c[0].rsplit("/", 1)[-1], *c[1:]]) for c in self.calls]


def _setup(
    monkeypatch: pytest.MonkeyPatch,
    runner: _Runner,
    present: set[str],
    key: bool = False,
    tmp_path: Path | None = None,
) -> None:
    monkeypatch.setattr(install_module, "_install_to_path", lambda: (True, False))
    monkeypatch.setattr(install_module.shutil, "which", lambda cmd: f"/bin/{cmd}" if cmd in present else None)
    monkeypatch.setattr(programs_module.subprocess, "run", runner)
    monkeypatch.setattr("reporails_cli.core.platform.config.api_key.has_api_key", lambda: key)
    if tmp_path is not None:
        monkeypatch.chdir(tmp_path)


def _runner_invoke() -> Any:
    return _runner.invoke(app, ["install"])


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_install_help_promises_the_plugin_commands() -> None:
    """`ails install --help` says the command prints how to connect the engine to an agent."""
    result = _runner.invoke(app, ["install", "--help"])
    normalized = " ".join(result.stdout.split())  # help text wraps at panel width

    assert result.exit_code == 0
    assert "add the plugin to Claude Code and Codex" in normalized


def _update_setup(monkeypatch: pytest.MonkeyPatch, runner: _Runner, present: set[str]) -> None:
    import reporails_cli.interfaces.cli.commands as commands_module

    monkeypatch.setattr(commands_module, "_update_engine", lambda: (True, False))
    monkeypatch.setattr(install_module.shutil, "which", lambda cmd: f"/bin/{cmd}" if cmd in present else None)
    monkeypatch.setattr(programs_module.subprocess, "run", runner)


def _plain(result: Any) -> str:
    return " ".join(result.stdout.split())


def _path_install(
    monkeypatch: pytest.MonkeyPatch, ails: str, uv: str | None, cache_dir: str | None
) -> tuple[bool, list[list[str]]]:
    """Run `_install_to_path` with `ails` on PATH, uv reporting `cache_dir` (None: the command fails)."""
    monkeypatch.setenv("PATH", os.path.dirname(ails))

    def which(cmd: str, mode: int = os.F_OK | os.X_OK, path: str | None = None) -> str | None:
        return uv if cmd == "uv" else None

    monkeypatch.setattr(install_module.shutil, "which", which)
    monkeypatch.setattr(
        install_module, "_ails_in_folder", lambda entry: ails if entry == os.path.dirname(ails) else None
    )
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> MagicMock:
        calls.append(cmd)
        result = MagicMock()
        ok = cmd[1:3] != ["cache", "dir"] or cache_dir is not None
        result.returncode = 0 if ok else 1
        result.stdout = f"{cache_dir}\n" if cmd[1:3] == ["cache", "dir"] else ""
        result.stderr = ""
        return result

    monkeypatch.setattr(programs_module.subprocess, "run", fake_run)
    return install_module._install_to_path(), calls
