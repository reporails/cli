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

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import (
    CrossFileFinding,
    FindingItem,
    FunnelError,
    Notice,
    QualityResult,
)
from reporails_cli.core.platform.dto.platform import CombinedResult, ServerReply
from reporails_cli.core.platform.dto.ruleset import Atom, FileRecord, RulesetMap
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.formatters.text import display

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


# ── _filter_quality: None guard + mean fallback (L512/L525) ────────────


# ── filter_ruleset_map_to_paths: None/empty guard + filtering (L534) ───


# ── _render_one_group: card cap boundary (L97) ─────────────────────────


# ── _render_cross_file_coordinates: pluralization branch (L136) ────────


# ── _render_detail_cta: held-key branch ───────────────────────────────


# ── _print_header: tier badge branch (L332) ────────────────────────────


# ── _detect_tier: derives from the wire tier, never local credentials ──


# ── _detect_agent_name: non-generic agent selection (L199) ─────────────


# ── build_file_groups: root used for file-type routing (L241) ─────────


# ── print_text_result: has_quality guard reached on no-findings path (L363) ──


class TestPrintTextResultHasQuality:
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    @pytest.mark.parametrize("with_finding", [False, True])
    @pytest.mark.parametrize("retryable", [None, True, False])
    def test_notices_print_last_after_the_score_with_one_blank_line(self, tmp_path, with_finding, retryable) -> None:
        findings = (
            (FindingItem(file=str(tmp_path / "CLAUDE.md"), line=2, severity="error", rule="CORE:S:0001", message="m"),)
            if with_finding
            else ()
        )
        reply = ServerReply(notices=(Notice("n", "info", "Zed notice text"),))
        result = CombinedResult(findings=findings, quality=None, reply=reply)
        error = None if retryable is None else FunnelError(error="timeout" if retryable else "invalid_api_key")
        with display.console.capture() as cap:
            display.print_text_result(
                RunContext(),
                result,
                elapsed_ms=0,
                ascii_mode=True,
                verbose=False,
                project_root=tmp_path,
                extras=display.TextExtras(funnel_error=error),
            )
        lines = cap.get().rstrip("\n").split("\n")
        at = lines.index("  Zed notice text")
        assert at == len(lines) - 1
        assert lines[at - 1] == ""
        assert lines[at - 2] != ""
        score_at = max(i for i, line in enumerate(lines) if "No findings." in line or "1 findings" in line)
        assert score_at < at
        if error is not None and not retryable:
            assert any("Server diagnostics unavailable." in line for line in lines[:at])


# ── _render_findings_and_scorecard: item-health gating (L423) ──────────


# ── Alias files render as one card, the header states the scanned count, the Cross-file list is capped ──


def _finding(path: str, line: int = 1, rule: str = "CORE:C:0042", message: str = "Vague") -> FindingItem:
    return FindingItem(file=path, line=line, severity="warning", rule=rule, message=message)


class TestGroupHeaderStatesScannedCount:
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_header_matches_the_summary_surface_row(self, tmp_path, capsys) -> None:
        # Three rule files scanned, one with a finding; a Main file keeps a second surface so the Summary rows render.
        rmap = _rmap(
            _frec("CLAUDE.md"),
            _frec(".claude/rules/a.md"),
            _frec(".claude/rules/b.md"),
            _frec(".claude/rules/c.md"),
        )
        result = CombinedResult(
            findings=(_finding(".claude/rules/a.md"), _finding("CLAUDE.md")), quality=QualityResult()
        )
        display.print_text_result(
            RunContext(), result, elapsed_ms=0, ascii_mode=True, verbose=False, ruleset_map=rmap, project_root=tmp_path
        )
        out = capsys.readouterr().out
        assert "Rules (3):" in out  # the Summary surface row
        assert "Rules (3)" in out.split("Summary")[0]  # the card group header says the same


class TestCrossFileListIsCapped:
    @staticmethod
    def _result(n: int) -> SimpleNamespace:
        coords = tuple(
            SimpleNamespace(count=i + 1, file_1=f"a{i}.md", file_2=f"b{i}.md", finding_type="overlap") for i in range(n)
        )
        return SimpleNamespace(cross_file_coordinates=coords)
