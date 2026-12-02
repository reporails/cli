"""An agent's `at_path_imports:` entry is read only when it holds the text "yes" or "no"; anything else is refused."""

from __future__ import annotations

from pathlib import Path

import pytest


pytestmark = [pytest.mark.unit, pytest.mark.subsys_lint]

_SOURCE = 'source: "https://example.com/docs"'


def _config(tmp_path: Path, entry: str) -> Path:
    path = tmp_path / "claude" / "config.yml"
    path.parent.mkdir(parents=True)
    path.write_text(f"prefix: CLAUDE\nname: Claude Code\n{entry}\n", encoding="utf-8")
    return path
