"""Unit tests for the Summary block's reading order and vocabulary.

The block answers three questions in order — what is my state (Quality), what
do I do now (Fix now), how big is the rest (Findings) — in one vocabulary
that never contradicts the file cards above it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pytest
from rich.text import Text

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FindingItem
from reporails_cli.core.platform.dto.models import Level
from reporails_cli.core.platform.dto.platform import CombinedStats, Omissions, ServerReply
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.formatters.text import scorecard
from reporails_cli.formatters.text.scorecard import (
    _render_verdict_block,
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


class TestExcludedLineOnEveryTextPath:
    @staticmethod
    def _no_findings(capsys: pytest.CaptureFixture[str], **fields: object) -> str:
        from reporails_cli.core.platform.dto.platform import CombinedResult
        from reporails_cli.formatters.text import display

        result = CombinedResult(**{"quality": None, **fields})  # type: ignore[arg-type]
        display.print_text_result(
            RunContext(), result, elapsed_ms=0, ascii_mode=True, verbose=False, project_root=_ROOT
        )
        return capsys.readouterr().out
