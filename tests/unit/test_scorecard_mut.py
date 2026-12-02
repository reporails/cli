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
    console,
    print_scorecard,
)
from tests.fake_surfaces import surface_scores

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


class TestSurfaceErrorCount:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_error_count_matches_error_findings(self) -> None:
        result = _Result(
            findings=(
                _Finding(severity="error"),
                _Finding(severity="warning"),
                _Finding(severity="info"),
            )
        )
        surfaces = surface_scores(result, _ROOT, _HOME)
        main = next(s for s in surfaces if s.name == "Main")
        assert main.errors == 1  # kills L176 == -> != (would count non-errors)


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
    def test_no_imported_surface_omits_imported_caption(self) -> None:
        # Surface set with NO Imported surface -> the "Imported files" caption must
        # not render; `== -> !=` on the any() would print it.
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
        assert "Imported files" not in out  # kills L573 == -> !=

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_capabilities_shown_without_quality(self) -> None:
        # has_quality=False -> multi_surface is False -> capabilities line renders.
        # The `and -> or` mutation on multi_surface would flip it True and suppress
        # the capabilities line.
        surfaces = [
            SurfaceHealth(name="Main", score=8.0, file_count=1, finding_count=0, item_count=1),
            SurfaceHealth(name="Nested", score=7.0, file_count=1, finding_count=0, item_count=1),
        ]
        out = _capture(
            print_scorecard,
            RunContext(),
            _Result(stats=_Stats(total_findings=0)),
            scope=ScopeInfo(type_str="2 files"),
            detail=ScorecardDetail(anchors=_ANCHORS, surface_health=surfaces),
        )
        assert "capabilities" in out  # kills L564 and -> or
        # multi_surface is False here, so the surface bars must NOT render; the
        # `and -> or` mutation on the render gate would emit the "Main (1):" bar.
        assert "Main (1)" not in out  # kills L569 and -> or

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

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_item_health_gated_off_without_quality(self) -> None:
        # has_quality=False -> both has_items (L565) and the elif gate (L575) are
        # False -> the item-health block must not render. Either `and -> or` mutation
        # flips has_items True / opens the elif, rendering the item rows. render_item_health
        # prints to item_scorecard's OWN console, so capture that one.
        from reporails_cli.formatters.text import item_scorecard

        items = [
            SurfaceHealth(name="itemalpha", score=8.0, file_count=1, finding_count=0, item_count=1),
            SurfaceHealth(name="itembeta", score=7.0, file_count=1, finding_count=0, item_count=1),
        ]
        with item_scorecard.console.capture() as icap:
            print_scorecard(
                RunContext(),
                _Result(stats=_Stats(total_findings=0)),
                scope=ScopeInfo(type_str="2 files"),
                detail=ScorecardDetail(anchors=_ANCHORS, item_health=items),
            )
        assert "itemalpha" not in icap.get()  # kills L565 and L575 and -> or


class TestFreeTierCta:
    """The free-tier Pro-upsell line must not send a signed-in user to `ails login`."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_keyless_free_user_gets_the_login_cta(self) -> None:
        from reporails_cli.formatters.text import scorecard

        with scorecard.console.capture() as cap:
            print_scorecard(
                _run(keyed=False),
                _full_result(),
                tier="free",
                scope=ScopeInfo(type_str="2 files"),
                detail=_DETAIL,
            )
        out = cap.get()
        assert "ails login" in out
        assert "reporails.com/account" not in out

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_keyed_free_user_gets_the_upgrade_cta(self) -> None:
        from reporails_cli.formatters.text import scorecard

        with scorecard.console.capture() as cap:
            print_scorecard(
                _run(keyed=True), _full_result(), tier="free", scope=ScopeInfo(type_str="2 files"), detail=_DETAIL
            )
        out = cap.get()
        assert "Upgrade to Pro" in out
        assert "reporails.com/account" in out
        assert "ails login" not in out

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_never_promises_a_fix_for_every_finding(self) -> None:
        """The upgrade line may promise the remaining findings, the remedies for
        them, and an order to apply them — it must never claim a fix for
        EVERY finding (some Pro findings carry no remedy either)."""
        from reporails_cli.formatters.text import scorecard

        with scorecard.console.capture() as cap:
            print_scorecard(
                _run(keyed=True), _full_result(), tier="free", scope=ScopeInfo(type_str="2 files"), detail=_DETAIL
            )
        out = cap.get().lower()
        assert "a fix for every finding" not in out
        assert "a remedy for every finding" not in out
        assert "pro adds the remedies" in out
        assert "the order to apply them" in " ".join(out.split())

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_free_line_replaces_not_joins_the_old_see_all_findings_cta(self) -> None:
        """Exactly one upgrade line per run — the new Pro line, never the old
        'See all N findings' wording beside it."""
        from reporails_cli.formatters.text import scorecard

        with scorecard.console.capture() as cap:
            print_scorecard(
                _run(keyed=True), _full_result(), tier="free", scope=ScopeInfo(type_str="2 files"), detail=_DETAIL
            )
        out = cap.get()
        assert "See all" not in out
        assert out.count("Upgrade to Pro") == 1


class TestProTierFixLocationLine:
    """The Pro run says how to fix the findings."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_pro_tier_gets_the_fix_line(self) -> None:
        from reporails_cli.formatters.text import scorecard

        with scorecard.console.capture() as cap:
            print_scorecard(
                RunContext(), _full_result(), tier="Pro", scope=ScopeInfo(type_str="2 files"), detail=_DETAIL
            )
        out = cap.get()
        assert "Fix them:" in out
        assert "ails install" in out
        assert "ask your coding agent to run the reporails heal" in out
        assert "The remedies are in" not in out

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_free_tier_does_not_get_the_pro_fix_location_line(self) -> None:
        from reporails_cli.formatters.text import scorecard

        with scorecard.console.capture() as cap:
            print_scorecard(
                _run(keyed=True), _full_result(), tier="free", scope=ScopeInfo(type_str="2 files"), detail=_DETAIL
            )
        out = cap.get()
        assert "MCP tools" not in out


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


class TestRefusedRunTerminal:
    """A refused run prints the funnel CTA alone, never the tier lines beneath it."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_pro_banner_with_payload_too_large_has_no_fix_location_line(self) -> None:
        from reporails_cli.core.platform.dto.diagnostics import FunnelError

        err = FunnelError(error="payload_too_large", tier="pro", status=413)
        out = _capture(
            print_scorecard,
            RunContext(),
            _Result(reply=ServerReply(server_error=err)),
            tier="Pro",
            detail=_DETAIL,
        )
        assert "/reporails:ails heal" not in out
        assert "ask it to run the reporails heal" not in out

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    @pytest.mark.parametrize(
        ("error", "tier", "status"),
        [("rate_limit_exceeded", "free", 429), ("invalid_api_key", "anonymous", 401)],
    )
    def test_refused_free_run_has_no_second_upgrade_prompt(self, error: str, tier: str, status: int) -> None:
        from reporails_cli.core.platform.dto.diagnostics import FunnelError

        err = FunnelError(error=error, tier=tier, status=status)
        out = _capture(
            print_scorecard,
            _run(keyed=True),
            _Result(reply=ServerReply(server_error=err)),
            tier="free",
            detail=_DETAIL,
        )
        assert "Upgrade to Pro" not in out
        assert "Pro adds the remedies" not in out


class TestElementIdentity:
    @staticmethod
    def _skills(tmp_path, *folders):
        files = tuple(_FileRec(str(tmp_path / f / "SKILL.md"), "skills", str(tmp_path / f)) for f in folders) + tuple(
            _FileRec(str(tmp_path / f / "ref.md"), "skills", str(tmp_path / f)) for f in folders
        )
        return _Map(files)
