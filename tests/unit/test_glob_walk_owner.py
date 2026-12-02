"""Glob matching goes through the project walker: it prunes excluded folders, follows symlinked
folders, matches case-insensitively on request and terminates on symlink cycles."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery import walk


def _write(path: Path, text: str = "# x\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _spy_listings(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    listed: list[str] = []
    real = walk.list_dir

    def spy(path: str) -> object:
        listed.append(path)
        return real(path)

    monkeypatch.setattr(walk, "list_dir", spy)
    return listed


def _rel(root: Path, paths: object) -> set[str]:
    return {p.relative_to(root).as_posix() for p in paths}  # type: ignore[attr-defined]
