"""Mutation-killing tests for formatters.text.item_scorecard.

Each test reddens when a specific injected operator bug returns (verified by
scripts/mutation_probe.py). See test_score.py for the renderer-contract suite.
item_scorecard has its own module-level `console`; the render tests patch THAT
to capture output.
"""

from __future__ import annotations

import io
from dataclasses import dataclass
from pathlib import Path

import pytest
from rich.console import Console

import reporails_cli.formatters.text.item_scorecard as isc
from reporails_cli.core.platform.dto.diagnostics import FileAnalysis, FindingItem, QualityResult
from reporails_cli.core.platform.dto.platform import CombinedResult
from reporails_cli.formatters.text.health import SurfaceHealth

_ROOT = Path("/proj")
_HOME = Path("/home/user")


@dataclass
class _FileRecord:
    path: str
    skill: str = ""


@dataclass
class _RulesetMap:
    files: tuple[_FileRecord, ...]


def _finding(severity: str) -> FindingItem:
    return FindingItem(file="CLAUDE.md", line=1, severity=severity, rule="CORE:S:0010", message="m")


# ── Severity counting (L58, L59, L60) ────────────────────────────────


# ── Item ordering (L82) ──────────────────────────────────────────────


class TestItemOrdering:
    """Worst-first with unscored last, alphabetical tiebreak."""

    def _result(self, *files: tuple[str, float | None]) -> CombinedResult:
        per_file = tuple(FileAnalysis(file=fp, display_score=ds, stats={"atoms": 1}) for fp, ds in files)
        return CombinedResult(per_file_analysis=per_file, quality=QualityResult())


# ── Display-name derivation (L94) ────────────────────────────────────


# ── Breakdown gate (L120) ────────────────────────────────────────────


# ── Band separation in render (L148, L149) ───────────────────────────


def _render(monkeypatch: pytest.MonkeyPatch, items: list[SurfaceHealth]) -> list[str]:
    sio = io.StringIO()
    monkeypatch.setattr(isc, "console", Console(file=sio, width=200, no_color=True, force_terminal=False))
    isc.render_item_health(items)
    return sio.getvalue().split("\n")


def _blank_between(lines: list[str], a: str, b: str) -> bool:
    i1 = next(i for i, ln in enumerate(lines) if a in ln)
    i2 = next(i for i, ln in enumerate(lines) if b in ln)
    return any(lines[k].strip() == "" for k in range(i1 + 1, i2))
