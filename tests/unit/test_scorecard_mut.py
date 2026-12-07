"""Mutation-closing tests for `formatters/text/scorecard.py`.

Each test pins a branch, count, or threshold that the mutation probe found
uncovered — the assertion reddens the moment the injected operator bug returns.
Fakes follow the duck-typed-dataclass + `console.capture()` pattern already used
in test_scorecard.py. Cosmetic display constants (exact label text with no
behavioral contract) are left in the equivalent bucket, not decorated here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import Level
from reporails_cli.core.platform.dto.platform import Omissions, ServerReply
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.formatters.text.health import SurfaceHealth
from reporails_cli.formatters.text.scorecard import (
    ScopeInfo,
    ScorecardDetail,
    _render_surface_health,
    console,
    print_scorecard,
)

_ROOT = Path("/proj")
_HOME = Path("/home/user")
_ANCHORS = PathAnchors(_ROOT, (_HOME,))

_DETAIL = ScorecardDetail(anchors=_ANCHORS)


def _run(*, keyed: bool) -> RunContext:
    """A run whose `has_api_key()` answers `keyed`."""
    run = RunContext()
    run.has_api_key = lambda: keyed  # type: ignore[method-assign]
    return run


# ── duck-typed fakes ──────────────────────────────────────────────────


@dataclass
class _Quality:
    display_score: float


@dataclass
class _Stats:
    errors: int = 0
    warnings: int = 0
    infos: int = 0
    total_findings: int = 0
    cross_file_repetitions: int = 0
    cross_file_overlaps: int = 0


@dataclass
class _Finding:
    severity: str = "info"
    rule: str = "CORE:S:0001"
    message: str = "example finding"
    file: str = "CLAUDE.md"
    convention: bool = False


@dataclass
class _Cross:
    finding_type: str
    file_1: str = ""
    file_2: str = ""


@dataclass
class _FileRec:
    path: str
    type: str = "generic"
    skill: str = ""
    agent: str = "claude"


@dataclass
class _Map:
    files: tuple = ()


@dataclass
class _Result:
    quality: _Quality | None = None
    stats: _Stats = field(default_factory=_Stats)
    findings: tuple = ()
    hints: object = None
    cross_file: tuple = ()
    cross_file_coordinates: tuple = ()
    per_file_analysis: tuple = ()
    reply: ServerReply = field(default_factory=ServerReply)
    omissions: Omissions = field(default_factory=Omissions)
    level: Level = Level.L0


def _capture(fn, *args, **kwargs) -> str:
    with console.capture() as cap:
        fn(*args, **kwargs)
    return " ".join(cap.get().split())


# ── compute_score ─────────────────────────────────────────────────────


# ── compute_surface_scores: error count ───────────────────────────────


# ── _count_categories ─────────────────────────────────────────────────


# ── _render_surface_health suppression ────────────────────────────────


# ── _render_verdict_block ─────────────────────────────────────────────


# ── _render_scope ─────────────────────────────────────────────────────


# ── _render_cross_file_counts ─────────────────────────────────────────


# ── print_scorecard integration (multi-surface gating) ────────────────


def _full_result() -> _Result:
    return _Result(quality=_Quality(display_score=8.0), stats=_Stats(total_findings=0))


class TestPrintScorecardGating:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.module("src/reporails_cli/formatters/text/scorecard.py")
    def test_capabilities_suppressed_when_multi_surface(self) -> None:
        # has_quality=True + 2 surfaces -> multi_surface True -> capabilities line
        # suppressed. `_render_scope(has_surface_health=multi_surface or has_items)`
        # with `or -> and` would recompute False and show the capabilities line.
        surfaces = [
            SurfaceHealth(name="Main", score=8.0, file_count=1, finding_count=0, item_count=1),
            SurfaceHealth(name="Nested", score=7.0, file_count=1, finding_count=0, item_count=1),
        ]
        out = _capture(
            print_scorecard,
            RunContext(),
            _full_result(),
            scope=ScopeInfo(type_str="2 files"),
            detail=ScorecardDetail(anchors=_ANCHORS, surface_health=surfaces),
        )
        assert "capabilities" not in out  # kills L567 or -> and


class TestSurfaceHealthWidth:
    """Two surfaces share a row only when both cells fit the terminal; otherwise one per row."""

    @staticmethod
    def _five() -> list[SurfaceHealth]:
        rows = [
            ("Main", 3.4, 1, 32, 0, 22, 10),
            ("Nested", 8.1, 2, 13, 2, 11, 2),
            ("Skills", 7.0, 15, 464, 33, 431, 15),
            ("Agents", 8.0, 14, 702, 28, 674, 14),
            ("Memory", 7.0, 29, 164, 87, 76, 12),
        ]
        return [
            SurfaceHealth(name=n, score=sc, file_count=fc, finding_count=fi, item_count=fc, errors=e)
            for n, sc, fc, fi, _m, _c, e in rows
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.module("src/reporails_cli/formatters/text/scorecard.py")
    def test_narrow_terminal_renders_one_surface_per_line(self, monkeypatch) -> None:
        from reporails_cli.formatters.text import scorecard

        monkeypatch.setattr(scorecard, "get_term_width", lambda: 96)
        with scorecard.console.capture() as cap:
            _render_surface_health(self._five())
        out = cap.get()
        lines = [ln for ln in out.splitlines() if ln.strip()]
        assert len(lines) == 5, out
        assert all(ln.count("):") == 1 for ln in lines), out
