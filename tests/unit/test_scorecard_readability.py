"""Unit tests for the Summary block's reading order and vocabulary.

The block answers three questions in order — what is my state (Quality), what
do I do now (Fix now), how big is the rest (Findings) — in one vocabulary
that never contradicts the file cards above it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from rich.text import Text

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FindingItem
from reporails_cli.core.platform.dto.models import Level
from reporails_cli.core.platform.dto.platform import CombinedStats, Omissions, ServerReply
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.formatters.text import item_scorecard, scorecard
from reporails_cli.formatters.text.health import SurfaceHealth
from reporails_cli.formatters.text.scorecard import (
    _render_verdict_block,
    _surface_cell,
)

_ROOT = Path("/proj")
_ANCHORS = PathAnchors(_ROOT, (Path("/home/user"),))


@dataclass
class _Quality:
    display_score: float | None = 7.4


@dataclass
class _Hint:
    count: int = 0
    error_count: int = 0
    warning_count: int = 0


@dataclass
class _Result:
    findings: tuple = ()
    stats: CombinedStats = field(default_factory=CombinedStats)
    quality: _Quality | None = None
    hints: tuple = ()
    per_file_analysis: tuple = ()
    reply: ServerReply = field(default_factory=ServerReply)
    omissions: Omissions = field(default_factory=Omissions)
    level: Level = Level.L0


def _f(rule: str, severity: str = "warning", tier: str = "", line: int = 1) -> FindingItem:
    return FindingItem(file="CLAUDE.md", line=line, severity=severity, rule=rule, message="m", impact_tier=tier)


def _result(findings: list[FindingItem], score: float | None = 7.4, hints: tuple = ()) -> _Result:
    stats = CombinedStats(
        total_findings=len(findings),
        errors=sum(1 for f in findings if f.severity == "error"),
        warnings=sum(1 for f in findings if f.severity == "warning"),
        infos=sum(1 for f in findings if f.severity == "info"),
    )
    return _Result(findings=tuple(findings), stats=stats, quality=_Quality(display_score=score), hints=hints)


def _plain(markup: str) -> str:
    return Text.from_markup(markup).plain


def _verdict(result: _Result, **kw: object) -> str:
    with scorecard.console.capture() as cap:
        _render_verdict_block(RunContext(), result, has_quality=True, elapsed_ms=0, **kw)  # type: ignore[arg-type]
    return cap.get()


_MIXED = [
    _f("CORE:C:0042", "error", "gate_mover", line=3),
    _f("CORE:C:0042", "error", "gate_mover", line=9),
    _f("CORE:C:0011", "error", "cosmetic"),
    _f("CORE:C:0044", "warning", "conditional"),
    _f("CORE:E:0004", "warning", "cosmetic"),
    _f("CORE:E:0003", "info", "cosmetic"),
]


class TestProLineNumber:
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    @pytest.mark.parametrize(
        ("count", "errors", "warnings", "expected"),
        [
            (1, 0, 1, "+ 1 Pro diagnostic (1 warning)"),
            (3, 1, 2, "+ 3 Pro diagnostics (1 error · 2 warnings)"),
        ],
    )
    def test_nouns_agree_with_their_counts(self, count: int, errors: int, warnings: int, expected: str) -> None:
        result = _result([], hints=(_Hint(count=count, error_count=errors, warning_count=warnings),))
        with scorecard.console.capture() as cap:
            scorecard._render_results_summary(result, _ANCHORS)
        assert expected in _plain(cap.get())


class TestSurfaceAndItemRows:
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_surface_row_reads_findings_then_errors(self) -> None:
        cell = _plain(
            _surface_cell(
                SurfaceHealth(name="Main", score=3.4, file_count=1, finding_count=27, item_count=1, errors=10)
            )
        )
        assert "27 findings · 10 errors" in cell
        for word in ("move", "cosmetic"):
            assert word not in cell, word
        assert re.search(r"\berr\b", cell) is None

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_surface_row_singular_and_error_free(self) -> None:
        one = _plain(
            _surface_cell(SurfaceHealth(name="Main", score=8.0, file_count=1, finding_count=1, item_count=1, errors=1))
        )
        assert "1 finding · 1 error" in one
        clean = _plain(
            _surface_cell(SurfaceHealth(name="Main", score=8.0, file_count=1, finding_count=5, item_count=1))
        )
        assert "5 findings" in clean
        assert "error" not in clean

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_item_row_reads_findings_then_errors_without_parentheses(self) -> None:
        cell = _plain(
            item_scorecard._item_cell(
                SurfaceHealth(name="qa", score=5.4, file_count=1, finding_count=35, item_count=1, errors=2), 8
            )
        )
        assert "35 findings · 2 errors" in cell
        assert "(" not in cell
        assert "cosmetic" not in cell
