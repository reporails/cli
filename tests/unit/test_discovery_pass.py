"""Both surfaces discover in one pass that reads each directory once."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest



@pytest.fixture
def walker_scans(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every directory the file walkers read from disk, in order."""
    seen: list[str] = []
    real = os.scandir

    def spy(path: str = ".") -> object:
        if sys._getframe(1).f_globals["__name__"] == "reporails_cli.core.discovery.walk":
            seen.append(str(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", spy)
    return seen


def _project(root: Path) -> Path:
    (root / ".git").mkdir(parents=True)
    (root / ".claude" / "skills" / "one").mkdir(parents=True)
    (root / ".claude" / "rules").mkdir(parents=True)
    (root / "pkg" / "deep").mkdir(parents=True)
    (root / "CLAUDE.md").write_text("# Project\n\n- Use uv.\n", encoding="utf-8")
    (root / "AGENTS.md").write_text("# Agents\n\n- Use uv.\n", encoding="utf-8")
    (root / "pkg" / "AGENTS.md").write_text("# Pkg\n\n- Use uv.\n", encoding="utf-8")
    (root / ".claude" / "rules" / "a.md").write_text("# A\n\n- Use uv.\n", encoding="utf-8")
    (root / ".claude" / "skills" / "one" / "SKILL.md").write_text(
        "---\nname: one\ndescription: Does one thing.\n---\n\n# One\n", encoding="utf-8"
    )
    return root
