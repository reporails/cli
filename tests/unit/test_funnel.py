"""Tests for funnel error parsing (policy.preflight) and CTA rendering (formatters.text.funnel_cta)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import ClassVar

import pytest

from reporails_cli.core.platform.dto.exclusion import FolderValue


@pytest.fixture
def no_key() -> bool:
    """The API-key answer of a keyless caller."""
    return False


@pytest.fixture
def held_key() -> bool:
    """The API-key answer of a caller holding an API key."""
    return True


def _dense_payload(spec: list[tuple[str, int]]) -> dict[str, object]:
    return {
        "files": [{"path": path} for path, _ in spec],
        "atoms": [{"fi": i} for i, (_, n) in enumerate(spec) for _ in range(n)],
    }


def _atoms_left(payload: dict[str, object], route: tuple[str, ...]) -> int:
    files = payload["files"]
    folders = [FolderValue((name,)) for name in route]
    left = 0
    for atom in payload["atoms"]:  # type: ignore[attr-defined]
        path = files[atom["fi"]]["path"]  # type: ignore[index]
        outside = path.startswith(("~/", "/"))
        if outside or not any(folder.holds(Path(path).as_posix()) for folder in folders):
            left += 1
    return left


class TestAtomCapRoute:
    _SPEC: ClassVar[list[tuple[str, int]]] = [
        ("docs/a.md", 4000),
        ("src/docs/b.md", 1500),
        ("api/c.md", 3500),
        ("tests/d.md", 2500),
        ("ROOT.md", 3500),
        ("~/.claude/CLAUDE.md", 1000),
    ]


class TestFileBudgetExceeded:
    BODY = json.dumps(
        {
            "error": "file_budget_exceeded",
            "tier": "anonymous",
            "limit": 1000,
            "files": 1200,
            "reset_in": 1800,
            "message": "File budget used up.",
        }
    )
