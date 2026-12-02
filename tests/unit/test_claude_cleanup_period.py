"""Claude Code's `cleanupPeriodDays` setting, read from the settings files the module already reads."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reporails_cli.core.platform.config import claude_settings


@pytest.fixture(autouse=True)
def _no_managed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real = claude_settings._settings_patterns

    def patterns(rules_root: Path) -> dict[str, list[str]]:
        scopes = real(rules_root)
        scopes["managed"] = [str(tmp_path / "managed" / "managed-settings.json")]
        scopes["managed_dropin"] = [str(tmp_path / "managed" / "d" / "*.json")]
        return scopes

    monkeypatch.setattr(claude_settings, "_settings_patterns", patterns)


def _set(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"cleanupPeriodDays": value}), encoding="utf-8")


def _user() -> Path:
    return Path.home() / ".claude" / "settings.json"
