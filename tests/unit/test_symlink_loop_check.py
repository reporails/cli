"""A circular symlink named like an instruction file is skipped by every stage of a check."""

from __future__ import annotations

from pathlib import Path

import pytest



def _project_with_loop(root: Path) -> Path:
    (root / "CLAUDE.md").write_text("# Project\n\nRun the tests before every commit.\n", encoding="utf-8")
    loop = root / "loop"
    loop.mkdir()
    (loop / "CLAUDE.md").symlink_to("x")
    (loop / "x").symlink_to("CLAUDE.md")
    return loop / "CLAUDE.md"


def _resolve_raising(monkeypatch: pytest.MonkeyPatch, winerror: int) -> None:
    def fake_resolve(self: Path, strict: bool = False) -> Path:
        exc = OSError(22, "windows resolve failure")
        exc.winerror = winerror  # type: ignore[attr-defined]
        raise exc

    monkeypatch.setattr(Path, "resolve", fake_resolve)
