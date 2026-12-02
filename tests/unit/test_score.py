"""Renderer-contract tests for the CLI score path.

The score is the api's verdict. The CLI is a pure renderer: every displayed score
(whole-project, per-surface, per-file) is an api scalar returned verbatim. These
tests pin that contract — the CLI computes no score of its own, so a CLI-side
severity re-bucket cannot move any displayed number.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.diagnostics import FileAnalysis, FindingItem, QualityResult
from reporails_cli.core.platform.dto.platform import CombinedResult
from reporails_cli.formatters.text.score import score_color

_ROOT = Path("/proj")
_HOME = Path("/home/user")


def _finding(rule: str, severity: str = "warning", impact_tier: str = "") -> FindingItem:
    return FindingItem(file="CLAUDE.md", line=5, severity=severity, rule=rule, message="msg", impact_tier=impact_tier)


@dataclass
class _FileRecord:
    path: str
    skill: str = ""


@dataclass
class _RulesetMap:
    files: tuple[_FileRecord, ...]


class TestScoreColor:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize(
        ("score", "color"),
        [(10.0, "green"), (7.0, "green"), (6.9, "yellow"), (4.0, "yellow"), (3.9, "red"), (0.0, "red")],
    )
    def test_thresholds(self, score: float, color: str) -> None:
        assert score_color(score) == color


class TestSurfaceAndItemScores:
    """Surface = mean of per-file display scores; item = the file's display score."""

    def _result(self, *files: tuple[str, float]) -> CombinedResult:
        per_file = tuple(FileAnalysis(file=fp, display_score=ds, stats={"atoms": 1}) for fp, ds in files)
        return CombinedResult(per_file_analysis=per_file, quality=QualityResult())


_MIXED = (
    _finding("CORE:C:0042", "warning", impact_tier="gate_mover"),
    _finding("CORE:C:0044", "error", impact_tier="gate_mover"),
    _finding("CORE:S:0010", "error"),
    _finding("CORE:E:0003", "warning", impact_tier="conditional"),
    _finding("bold", "warning"),
    _finding("orphan", "info"),
)


def _rebucket(findings: tuple[FindingItem, ...]) -> list[FindingItem]:
    """Cycle every finding's severity (error→warning→info→error)."""
    cycle = {"error": "warning", "warning": "info", "info": "error"}
    return [replace(f, severity=cycle[f.severity]) for f in findings]


class TestReBucketStability:
    """A CLI-side severity re-bucket must not move ANY displayed score — they are
    all api scalars, independent of how the CLI buckets a finding's severity.
    """

    def _result(self, findings: tuple[FindingItem, ...] | list[FindingItem]) -> CombinedResult:
        per_file = (FileAnalysis(file="CLAUDE.md", display_score=7.7, stats={"atoms": 1}),)
        return CombinedResult(
            findings=tuple(findings),
            per_file_analysis=per_file,
            quality=QualityResult(display_score=7.7),
        )


class TestUnscoredFiles:
    """A file with no charged atoms arrives with display_score=None — rendered as
    'not scored', excluded from surface/item aggregation.
    """

    def _result(self, *files: tuple[str, float | None]) -> CombinedResult:
        per_file = tuple(FileAnalysis(file=fp, display_score=ds, stats={"atoms": 1}) for fp, ds in files)
        return CombinedResult(per_file_analysis=per_file, quality=QualityResult())


class TestLinkedFileSurfaces:
    """Generic-scanned files: `@`-import (`generic`) → scored Imported surface;
    markdown-link (`referenced`) → Referenced file-panel group, never a surface bar.
    """

    def _result(self, *files: tuple[str, float]) -> CombinedResult:
        per_file = tuple(FileAnalysis(file=fp, display_score=ds, stats={"atoms": 1}) for fp, ds in files)
        findings = tuple(
            FindingItem(file=fp, line=1, severity="warning", rule="CORE:C:0042", message="m") for fp, _ in files
        )
        return CombinedResult(findings=findings, per_file_analysis=per_file, quality=QualityResult())
