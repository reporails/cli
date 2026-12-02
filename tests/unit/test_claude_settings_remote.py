"""Claude Code's managed tier: server-managed settings (the remote cache) before the managed files."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reporails_cli.core.platform.config import claude_settings

NO_PROJECT = Path("no-project")
PLUGIN_ID = "cc-plugin-agents-md@builtin"

pytestmark = [pytest.mark.unit, pytest.mark.subsys_classify]


def _mode(value: str) -> dict:
    return {"pluginConfigs": {PLUGIN_ID: {"options": {"instructionFiles": value}}}}


@pytest.fixture
def tiers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    paths = {"remote": tmp_path / "remote-settings.json", "managed": tmp_path / "managed-settings.json"}
    monkeypatch.setattr(
        claude_settings, "_settings_patterns", lambda _root: {name: [str(path)] for name, path in paths.items()}
    )
    return paths


def _put(path: Path, data: dict | str) -> None:
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
