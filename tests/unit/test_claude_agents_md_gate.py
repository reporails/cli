"""Claude Code reads AGENTS.md only under the condition its own settings decide.

Claude Code loads `AGENTS.md` through its built-in `agents-md` plugin. With the default
`claude-md-or-agents-md` setting it reads the root `AGENTS.md` and `.claude/AGENTS.md`
only when no `CLAUDE.md`, `.claude/CLAUDE.md` or `CLAUDE.local.md` sits in the working
directory or above it, and a subdirectory's `AGENTS.md` on demand when that subdirectory
has none of those files. `claude-md-and-agents-md` reads both; `claude-md`,
`managed-only` and a turned-off plugin read no `AGENTS.md`. The setting counts in the
user's and managed settings, never in a project's own settings files.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reporails_cli.core.platform.config import claude_settings


def _write(path: Path, text: str = "# Notes\n\nRun the tests.\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


CURRENT_ID = "cc-plugin-agents-md@builtin"
LEGACY_ID = "agents-md@builtin"


def _settings(path: Path, *, mode: str | None = None, enabled: bool | None = None, plugin_id: str = LEGACY_ID) -> None:
    data: dict = {}
    if mode is not None:
        data["pluginConfigs"] = {plugin_id: {"options": {"instructionFiles": mode}}}
    if enabled is not None:
        data["enabledPlugins"] = {plugin_id: enabled}
    _write(path, json.dumps(data))


@pytest.fixture
def no_managed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Point the managed settings at a scratch directory so the machine's own policy
    never decides a test."""
    managed_dir = tmp_path / "managed"
    real = claude_settings._settings_patterns

    def patterns(rules_root: Path) -> dict[str, list[str]]:
        scopes = real(rules_root)
        scopes["managed"] = [str(managed_dir / "managed-settings.json")]
        scopes["managed_dropin"] = [str(managed_dir / "managed-settings.d" / "*.json")]
        return scopes

    monkeypatch.setattr(claude_settings, "_settings_patterns", patterns)
    return managed_dir


def _user_settings() -> Path:
    return Path.home() / ".claude" / "settings.json"


# ── the setting ──────────────────────────────────────────────────────


# ── the gate ─────────────────────────────────────────────────────────


def _project(tmp_path: Path) -> tuple[Path, list[Path]]:
    project = tmp_path / "proj"
    files = [
        _write(project / "AGENTS.md"),
        _write(project / ".claude" / "AGENTS.md"),
        _write(project / "pkg" / "AGENTS.md"),
        _write(project / "own" / "AGENTS.md"),
        _write(project / ".agents" / "AGENTS.md"),
    ]
    _write(project / "own" / "CLAUDE.md")
    return project, files


def _rel(project: Path, files: list[Path]) -> set[str]:
    return {f.relative_to(project).as_posix() for f in files}
