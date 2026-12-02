"""Mutation-killing behavioral tests for formatters/text/display.py.

Each test pins a branch, count, or threshold that a mutation probe found
uncovered — the assertion reddens the moment the injected bug returns. Cosmetic
display constants (whose exact text carries no behavioral contract) are left to
the equivalent-mutant bucket and not decorated here.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.platform.dto.diagnostics import (
    CrossFileFinding,
    FileAnalysis,
    FindingItem,
    QualityResult,
)
from reporails_cli.core.platform.dto.platform import CombinedResult, CombinedStats
from reporails_cli.core.platform.dto.ruleset import Atom, FileRecord, RulesetMap
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.formatters.text import file_groups
from reporails_cli.formatters.text.path_filter import (
    _filter_quality,
    filter_result_to_paths,
    filter_ruleset_map_to_paths,
)

_ANCHORS = PathAnchors(Path("/proj"), (Path("/home/user"),))


def _rmap(*records: FileRecord, atoms: tuple[Atom, ...] = ()) -> RulesetMap:
    return RulesetMap(
        schema_version="1",
        embedding_model="",
        generated_at="2026-01-01T00:00:00Z",
        files=records,
        atoms=atoms,
    )


def _ratom(file_path: str) -> Atom:
    return Atom(
        line=1,
        text="x",
        kind="excitation",
        charge="NEUTRAL",
        charge_value=0,
        modality="none",
        specificity="abstract",
        file_path=file_path,
    )


def _frec(path: str) -> FileRecord:
    return FileRecord(path=path, content_hash=f"sha256:{path}")


def _atom(charge: int, ambiguous: bool = False) -> SimpleNamespace:
    return SimpleNamespace(charge_value=charge, ambiguous=ambiguous)


# ── _count_atoms: directive / constraint / prose counts (L184) ────────


# ── filter_result_to_paths: cross-file scoping + stat counts (L479/487/488) ──


def _cff(f1: str, f2: str, ftype: str) -> CrossFileFinding:
    return CrossFileFinding(file_1=f1, file_2=f2, line_1=1, line_2=1, finding_type=ftype)


class TestFilterResultCrossFile:
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_cross_file_scope_and_stat_counts(self, tmp_path) -> None:
        a = tmp_path / "a.md"
        b = tmp_path / "b.md"
        z = tmp_path / "z.md"  # out of scope
        # cf_ab: both in scope; cf_az: only file_1 in scope (exercises the OR);
        # cf_rep: repetition in scope.
        cross = (
            _cff(str(a), str(b), "conflict"),
            _cff(str(a), str(z), "conflict"),
            _cff(str(a), str(b), "repetition"),
        )
        result = CombinedResult(findings=(), cross_file=cross, stats=CombinedStats())

        filtered = filter_result_to_paths(result, {a, b}, PathAnchors(tmp_path, (tmp_path,)))

        # All three have file_1=a in scope; with `or->and`, cf_az (file_2 out) is dropped.
        assert len(filtered.cross_file) == 3  # kills the `or -> and` scoping mutant
        # 1 repetition among the kept rows; a `== -> !=` would count the two
        # non-repetition rows instead.
        assert filtered.stats.cross_file_repetitions == 1

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_overlap_pair_count_follows_the_narrowed_rows(self, tmp_path) -> None:
        a, b, y, z = (tmp_path / n for n in ("a.md", "b.md", "y.md", "z.md"))
        cross = (
            _cff(str(a), str(b), "overlap"),
            _cff(str(b), str(a), "overlap"),  # same pair, other orientation
            _cff(str(y), str(z), "overlap"),  # out of scope
        )
        result = CombinedResult(findings=(), cross_file=cross, stats=CombinedStats(cross_file_overlaps=2))

        filtered = filter_result_to_paths(result, {a, b}, PathAnchors(tmp_path, (tmp_path,)))

        assert filtered.stats.cross_file_overlaps == 1


# ── _filter_quality: None guard + mean fallback (L512/L525) ────────────


class TestFilterQuality:
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_none_quality_returns_none(self) -> None:
        # per_file carries a band so a mutated `is not None` branch would proceed
        # into dataclasses.replace(None, ...) and raise — either way the current
        # contract (return None) is what must hold.
        per_file = (FileAnalysis(file="a.md", display_score=8.0, stats={"atoms": 1}),)
        assert _filter_quality(None, per_file) is None  # kills L512 `is -> is not`

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_mean_none_falls_back_to_aggregate_score(self) -> None:
        quality = QualityResult(display_score=7.0)
        # per_file has atoms (not filtered out) but no per-file display score, so the
        # mean is None and must fall back to the aggregate 7.0.
        per_file = (FileAnalysis(file="a.md", display_score=None, stats={"atoms": 2}),)
        out = _filter_quality(quality, per_file)
        assert out is not None
        assert out.display_score == 7.0  # kills L525 `is -> is not` (would keep None)


# ── filter_ruleset_map_to_paths: None/empty guard + filtering (L534) ───


class TestFilterRulesetMap:
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_filters_to_targeted_paths(self, tmp_path) -> None:
        # Build the real Pydantic RulesetMap (not a dataclass stub): the filter uses
        # model_copy, so a stub would false-green while production crashed.
        rm = _rmap(_frec("a.md"), _frec("b.md"), atoms=(_ratom("a.md"), _ratom("b.md")))
        out = filter_ruleset_map_to_paths(rm, {tmp_path / "a.md"}, tmp_path)
        assert [f.path for f in out.files] == ["a.md"]  # kills `is -> is not` (would skip filtering)
        assert [a.file_path for a in out.atoms] == ["a.md"]

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_empty_paths_returns_unchanged(self, tmp_path) -> None:
        rm = _rmap(_frec("a.md"), _frec("b.md"))
        out = filter_ruleset_map_to_paths(rm, set(), tmp_path)
        # `None or not paths` short-circuits on empty paths -> unchanged; `or->and`
        # would fall through and filter everything out.
        assert out is rm  # kills `or -> and`


# ── _render_one_group: card cap boundary (L97) ─────────────────────────


# ── _render_cross_file_coordinates: pluralization branch (L136) ────────


# ── _render_detail_cta: held-key branch ───────────────────────────────


# ── _print_header: tier badge branch (L332) ────────────────────────────


# ── _detect_tier: derives from the wire tier, never local credentials ──


# ── _detect_agent_name: non-generic agent selection (L199) ─────────────


# ── build_file_groups: root used for file-type routing (L241) ─────────


# ── print_text_result: has_quality guard reached on no-findings path (L363) ──


# ── _render_findings_and_scorecard: item-health gating (L423) ──────────


# ── Alias files render as one card, the header states the scanned count, the Cross-file list is capped ──


def _finding(path: str, line: int = 1, rule: str = "CORE:C:0042", message: str = "Vague") -> FindingItem:
    return FindingItem(file=path, line=line, severity="warning", rule=rule, message=message)


class TestAliasFilesRenderOneCard:
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_alias_hints_fold_into_the_canonical_card_once(self, tmp_path) -> None:
        from reporails_cli.core.platform.dto.diagnostics import Hint

        hint = {"diagnostic_type": "CORE:C:0044", "count": 1, "severity": "warning", "warning_count": 1}
        hints = [Hint(file="AGENTS.md", **hint), Hint(file="CLAUDE.md", **hint)]
        anchors = PathAnchors(tmp_path, (tmp_path,))
        folded = file_groups.build_hints_by_file(hints, anchors, {"AGENTS.md": ["CLAUDE.md"]})
        assert list(folded) == ["AGENTS.md"]
        assert len(folded["AGENTS.md"]) == 1
