"""The walkers read each directory once per discovery pass and resolve only symlinks."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from reporails_cli.core.discovery import walk as ad


class _PruneNothing:
    """A pruner that skips no folder."""

    def prunes(self, path: str, name: str, real: str) -> bool:
        return False


def _tree(root: Path) -> None:
    for sub in ("a/b/c", "a/d", "e"):
        (root / sub).mkdir(parents=True)
    (root / "CLAUDE.md").write_text("x\n", encoding="utf-8")
    (root / "a" / "b" / "AGENTS.md").write_text("x\n", encoding="utf-8")
    (root / "a" / "b" / "c" / "SKILL.md").write_text("x\n", encoding="utf-8")
    (root / "e" / "skill.md").write_text("x\n", encoding="utf-8")


@pytest.fixture
def scans(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every directory `os.scandir` is asked to read, in order."""
    seen: list[str] = []
    real = os.scandir

    def spy(path: str) -> object:
        seen.append(str(path))
        return real(path)

    monkeypatch.setattr(ad.os, "scandir", spy)
    return seen
