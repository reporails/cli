"""Unit tests for the grade a client-reported finding takes from the reply."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.adapters.api_client import _deserialize_lint_result
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FindingItem, LocalTier

ANCHORS = RunContext().home().anchors(Path("/proj"))


def _f(file: str, rule: str, line: int = 1, tier: str = "") -> FindingItem:
    return FindingItem(file=file, line=line, severity="error", rule=rule, message="m", impact_tier=tier)


def _row(file: str, rule: str, line: int, tier: str) -> LocalTier:
    return LocalTier(file=file, rule=rule, line=line, impact_tier=tier)


class TestReadLocalTiers:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_rows_are_read_from_the_report(self) -> None:
        data = {
            "report": {"local_tiers": [{"file": "a.md", "rule": "CORE:C:0011", "line": 3, "impact_tier": "cosmetic"}]}
        }
        rows = _deserialize_lint_result(data).report.local_tiers
        assert rows == (LocalTier(file="a.md", rule="CORE:C:0011", line=3, impact_tier="cosmetic"),)

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize("report", [{}, {"local_tiers": None}, {"local_tiers": "x"}, {"local_tiers": []}])
    def test_a_missing_null_or_empty_list_is_no_rows(self, report: dict) -> None:
        assert _deserialize_lint_result({"report": report}).report.local_tiers == ()

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    def test_a_malformed_row_is_skipped_and_the_rest_are_kept(self) -> None:
        good = {"file": "a.md", "rule": "CORE:C:0011", "line": 3, "impact_tier": "conditional"}
        rows = [
            "junk",
            None,
            {"file": "a.md", "rule": "CORE:C:0011", "line": "x", "impact_tier": "conditional"},
            {"file": "a.md", "rule": "CORE:C:0011", "line": 3},
            {"rule": "CORE:C:0011", "line": 3, "impact_tier": "conditional"},
            good,
        ]
        out = _deserialize_lint_result({"report": {"local_tiers": rows}}).report.local_tiers
        assert out == (LocalTier(file="a.md", rule="CORE:C:0011", line=3, impact_tier="conditional"),)
