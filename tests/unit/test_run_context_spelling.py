"""One run keeps each spelling of a linked folder apart: agents, aliases and config follow the path as written."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest


pytestmark = [
    pytest.mark.unit,
    pytest.mark.subsys_lint,
    pytest.mark.skipif(sys.platform == "win32", reason="symlinks require admin on Windows"),
]


def _linked_project(tmp_path: Path) -> tuple[Path, Path]:
    real = tmp_path / "dotfiles" / "claude"
    real.mkdir(parents=True)
    (real / "CLAUDE.md").write_text("# Main\n", encoding="utf-8")
    link = tmp_path / "home" / ".claude"
    link.parent.mkdir()
    os.symlink(str(real), str(link))
    return real, link
