"""Tests for core/merger.py — result merging."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import (
    CrossFileFinding,
    Diagnostic,
    FileAnalysis,
    QualityResult,
    RulesetReport,
)
from reporails_cli.core.platform.dto.models import LocalFinding
from reporails_cli.core.platform.runtime.merger import collapse_same_secret, merge_results, overlapping_pairs

ROOT = Path("/proj")


@pytest.fixture
def m_findings() -> list[LocalFinding]:
    return [
        LocalFinding("CLAUDE.md", 10, "warning", "CORE:S:0005", "Missing section", source="m_probe"),
        LocalFinding("CLAUDE.md", 20, "error", "CORE:S:0001", "No root file", source="m_probe"),
    ]


@pytest.fixture
def client_findings() -> list[LocalFinding]:
    return [
        LocalFinding("CLAUDE.md", 30, "warning", "ordering", "Constraint before directive", source="client_check"),
    ]


class TestMergeResults:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_content_check_finding_gives_way_to_the_server_finding_and_a_client_format_stays(self) -> None:
        content = LocalFinding(
            "CLAUDE.md",
            5,
            "warning",
            "CORE:S:0039",
            "local heading",
            source="client_check",
            check_id="CORE.S.0039.content_check",
        )
        code = LocalFinding(
            "CLAUDE.md", 7, "warning", "CORE:E:0003", "use backticks", source="client_check", check_id="format"
        )
        server = RulesetReport(
            per_file=(
                FileAnalysis(
                    file="CLAUDE.md",
                    diagnostics=(
                        Diagnostic("CLAUDE.md", 5, "warning", "CORE:S:0039", "server heading", "Move it"),
                        Diagnostic("CLAUDE.md", 7, "warning", "CORE:E:0003", "bold on a prohibition", "Italics"),
                    ),
                ),
            ),
            quality=QualityResult(),
        )
        result = merge_results(RunContext(), [], [content, code], server, project_root=ROOT)
        assert sorted((f.line, f.message) for f in result.findings) == [
            (5, "server heading"),
            (7, "bold on a prohibition"),
            (7, "use backticks"),
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_stats_count_overlapping_file_pairs_not_rows(self) -> None:
        # One overlap row per shared instruction; the stat counts distinct file
        # pairs, whichever way round a row names them. Overlap rows pass the
        # conflict filter and never inflate the repetition count.
        def _row(f1: str, f2: str, ln: int, kind: str = "overlap") -> CrossFileFinding:
            return CrossFileFinding(file_1=f1, file_2=f2, line_1=ln, line_2=ln, finding_type=kind)

        findings = (
            _row("a.md", "b.md", 1),
            _row("a.md", "b.md", 2),
            _row("b.md", "a.md", 3),
            _row("c.md", "d.md", 4),
            _row("a.md", "b.md", 9, "repetition"),
        )
        result = merge_results(RunContext(), [], [], RulesetReport(cross_file=findings), project_root=ROOT)
        assert len(result.cross_file) == 5
        assert result.stats.cross_file_overlaps == 2
        assert result.stats.cross_file_repetitions == 1
        assert overlapping_pairs(result.cross_file) == [("a.md", "b.md"), ("c.md", "d.md")]  # most shared first


class TestSameSecretDedup:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_equal_severity_keeps_the_subagent_finding(self) -> None:
        """When both credential findings carry the same severity, the subagent rule's
        finding is the one reported, whichever arrived first."""
        secret = 'api_key = "sk-live-abc123"'
        findings = [
            LocalFinding(".claude/agents/helper.md", 3, "error", "CORE:G:0002", "Credential", signature=secret),
            LocalFinding(".claude/agents/helper.md", 3, "error", "CORE:G:0009", "Credential", signature=secret),
        ]
        result = collapse_same_secret(merge_results(RunContext(), findings, [], None, project_root=ROOT))
        assert [f.rule for f in result.findings] == ["CORE:G:0009"]
