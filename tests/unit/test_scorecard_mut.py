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
    _render_cross_file_counts,
    _render_surface_health,
    _render_verdict_block,
    compute_score,
    console,
    print_scorecard,
)
from tests.fake_surfaces import namer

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


class TestComputeScore:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_no_quality_flag_returns_zero(self) -> None:
        # has_quality=False must short-circuit to 0.0 even when a quality object is
        # present; the `and -> or` mutation would return the display_score instead.
        result = _Result(quality=_Quality(display_score=9.0))
        assert compute_score(result, has_quality=False) == 0.0  # kills L49 and -> or


# ── compute_surface_scores: error count ───────────────────────────────


# ── _count_categories ─────────────────────────────────────────────────


# ── _render_surface_health suppression ────────────────────────────────


# ── _render_verdict_block ─────────────────────────────────────────────


class TestVerdictBlock:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_no_quality_renders_na(self) -> None:
        # has_quality=False must render the n/a line, not a score; `and -> or` would
        # try to render the score from the present quality object.
        result = _Result(quality=_Quality(display_score=9.0), stats=_Stats())
        out = _capture(_render_verdict_block, RunContext(), result, False, 0, hint_errors=0)
        assert "n/a" in out  # kills L342 and -> or

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_unscored_project_renders_na_without_raising(self) -> None:
        # `quality` is present (has_quality=True) but `display_score` is `None` — a
        # project where no file had any charged atoms. Must render the distinct
        # "no scorable content" line, not raise `TypeError: float() ... NoneType`,
        # and must NOT read as the offline "server diagnostics unavailable" case.
        result = _Result(quality=_Quality(display_score=None), stats=_Stats())
        out = _capture(_render_verdict_block, RunContext(), result, True, 0, hint_errors=0)
        assert "n/a" in out
        assert "no scorable content" in out
        assert "server diagnostics unavailable" not in out


# ── _render_scope ─────────────────────────────────────────────────────


# ── _render_cross_file_counts ─────────────────────────────────────────


class TestCrossFileCounts:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_overlap_line_names_the_three_most_shared_pairs(self) -> None:
        # Pairs ranked by shared-instruction rows; the fourth and fifth are counted, not named.
        rows = tuple(
            _Cross("overlap", f"{f1}.md", f"{f2}.md")
            for f1, f2, n in (("a", "b", 1), ("c", "d", 5), ("e", "f", 3), ("g", "h", 2), ("i", "j", 1))
            for _ in range(n)
        )
        out = _capture(
            _render_cross_file_counts,
            _Result(stats=_Stats(cross_file_overlaps=5), cross_file=rows),
            _ANCHORS,
        )
        assert out == (
            "5 element pairs overlap in topic \u2014 keep each topic in one file "
            "c.md \u2194 d.md e.md \u2194 f.md g.md \u2194 h.md "
            "+2 more pairs \u00b7 ails check -v shows each file's overlaps"
        )

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_pairs_name_harness_elements_collapse_and_group(self, tmp_path) -> None:
        def rec(path, type_, skill=""):
            return _FileRec(str(tmp_path / path), type_, str(tmp_path / skill) if skill else "")

        files = (
            rec(".claude/skills/audit-checks/SKILL.md", "skills", ".claude/skills/audit-checks"),
            rec(".claude/skills/audit-checks/ref.md", "skills", ".claude/skills/audit-checks"),
            rec(".claude/skills/tighten-language/SKILL.md", "skills", ".claude/skills/tighten-language"),
            rec(".claude/skills/write-rule/SKILL.md", "skills", ".claude/skills/write-rule"),
            rec(".claude/agents/lead.md", "agents"),
            rec("CLAUDE.md", "main"),
            rec("AGENTS.md", "main"),
            rec("docs/x.md", "generic"),
        )
        a1, a2 = ".claude/skills/audit-checks/SKILL.md", ".claude/skills/audit-checks/ref.md"
        tl, wr = ".claude/skills/tighten-language/SKILL.md", ".claude/skills/write-rule/SKILL.md"
        ag = ".claude/agents/lead.md"
        pairs = [
            (a1, tl, 4),
            (a2, tl, 3),
            (a1, wr, 2),
            (tl, wr, 2),
            (ag, "CLAUDE.md", 1),
            (ag, a1, 1),
            ("AGENTS.md", "docs/x.md", 1),
        ]
        rows = tuple(_Cross("overlap", str(tmp_path / x), str(tmp_path / y)) for x, y, n in pairs for _ in range(n))
        result = _Result(stats=_Stats(cross_file_overlaps=7), cross_file=rows)
        out = _capture(
            _render_cross_file_counts, result, PathAnchors(tmp_path, (_HOME,)), namer(_Map(files), tmp_path, _HOME)
        )
        assert out == (
            "6 element pairs overlap in topic \u2014 keep each topic in one file "
            "audit-checks (skill) \u2194 tighten-language, write-rule, lead (agent) "
            "tighten-language (skill) \u2194 write-rule "
            "lead (agent) \u2194 CLAUDE.md "
            "+1 more pair \u00b7 ails check -v shows each file's overlaps"
        )

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_overlap_pairs_are_named_relative_to_the_project(self, tmp_path) -> None:
        rows = (_Cross("overlap", str(tmp_path / "CLAUDE.md"), str(tmp_path / ".claude/skills/qa/SKILL.md")),)
        result = _Result(stats=_Stats(cross_file_overlaps=1), cross_file=rows)
        out = _capture(_render_cross_file_counts, result, PathAnchors(tmp_path, (_HOME,)))
        assert out.endswith(".claude/skills/qa/SKILL.md \u2194 CLAUDE.md")

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_single_overlap_pair_reads_singular(self) -> None:
        rows = (_Cross("overlap", "a.md", "b.md"),)
        out = _capture(
            _render_cross_file_counts,
            _Result(stats=_Stats(cross_file_overlaps=1), cross_file=rows),
            _ANCHORS,
        )
        assert "1 element pair overlaps in topic" in out
        assert "more" not in out


# ── print_scorecard integration (multi-surface gating) ────────────────


def _full_result() -> _Result:
    return _Result(quality=_Quality(display_score=8.0), stats=_Stats(total_findings=0))


class TestPrintScorecardGating:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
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
    def test_narrow_terminal_renders_one_surface_per_line(self, monkeypatch) -> None:
        from reporails_cli.formatters.text import scorecard

        monkeypatch.setattr(scorecard, "get_term_width", lambda: 96)
        with scorecard.console.capture() as cap:
            _render_surface_health(self._five())
        out = cap.get()
        lines = [ln for ln in out.splitlines() if ln.strip()]
        assert len(lines) == 5, out
        assert all(ln.count("):") == 1 for ln in lines), out


class TestElementIdentity:
    @staticmethod
    def _skills(tmp_path, *folders):
        files = tuple(_FileRec(str(tmp_path / f / "SKILL.md"), "skills", str(tmp_path / f)) for f in folders) + tuple(
            _FileRec(str(tmp_path / f / "ref.md"), "skills", str(tmp_path / f)) for f in folders
        )
        return _Map(files)

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_overlap_inside_one_skill_prints_no_headline(self, tmp_path) -> None:
        rmap = self._skills(tmp_path, ".claude/skills/foo")
        rows = (
            _Cross(
                "overlap", str(tmp_path / ".claude/skills/foo/SKILL.md"), str(tmp_path / ".claude/skills/foo/ref.md")
            ),
        )
        result = _Result(stats=_Stats(cross_file_overlaps=1), cross_file=rows)
        out = _capture(_render_cross_file_counts, result, PathAnchors(tmp_path, (_HOME,)), namer(rmap, tmp_path, _HOME))
        assert out == ""


class TestSummaryLineShape:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_summary_line_names_memory_files_by_stem_and_drops_the_kind_for_same_kind_partners(self, tmp_path) -> None:
        mem = [str(tmp_path / "memory" / n) for n in ("feedback_a.md", "feedback_b.md", "MEMORY.md")]
        rmap = _Map(tuple(_FileRec(m, "memory") for m in mem))
        rows = (_Cross("overlap", mem[0], mem[1]), _Cross("overlap", mem[0], mem[2]))
        result = _Result(stats=_Stats(cross_file_overlaps=2), cross_file=rows)
        out = _capture(_render_cross_file_counts, result, PathAnchors(tmp_path, (_HOME,)), namer(rmap, tmp_path, _HOME))
        assert out.endswith("MEMORY.md (memory index) \u2194 feedback_a (memory) feedback_a (memory) \u2194 feedback_b")
