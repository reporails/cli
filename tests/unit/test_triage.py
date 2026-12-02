"""Unit tests for formatters/triage.py — grade reading and the shown-or-collapsed split."""

from __future__ import annotations



from reporails_cli.core.platform.dto.diagnostics import FindingItem
from reporails_cli.formatters.triage import (
    Regime,
    classify_regime,
)


def _finding(rule: str, severity: str = "warning", line: int = 5, impact_tier: str = "") -> FindingItem:
    return FindingItem(file="a.md", line=line, severity=severity, rule=rule, message="msg", impact_tier=impact_tier)


def _regime(token: str) -> Regime | None:
    return classify_regime({"triage_tier": token})


class TestSplitConventions:
    @staticmethod
    def _mixed() -> list[FindingItem]:
        return [
            _finding("CORE:C:0005"),
            _finding("CORE:C:0042", severity="error"),
            _finding("CORE:C:0007"),
        ]
