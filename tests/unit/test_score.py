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

from reporails_cli.core.platform.dto.diagnostics import FindingItem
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
    @pytest.mark.module("src/reporails_cli/formatters/text/score.py")
    @pytest.mark.parametrize(
        ("score", "color"),
        [(10.0, "green"), (7.0, "green"), (6.9, "yellow"), (4.0, "yellow"), (3.9, "red"), (0.0, "red")],
    )
    def test_thresholds(self, score: float, color: str) -> None:
        assert score_color(score) == color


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
