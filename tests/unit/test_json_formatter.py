"""Tests for formatters/json.py — JSON output format."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.platform import CombinedResult, CombinedStats
from reporails_cli.formatters.json import format_combined_result

pytestmark = pytest.mark.module("src/reporails_cli/formatters/json.py")

_ROOT = Path("/proj")


def _result(**overrides: object) -> CombinedResult:
    defaults: dict[str, object] = {
        "findings": (),
        "cross_file": (),
        "quality": None,
        "per_file_analysis": (),
        "stats": CombinedStats(total_findings=0, errors=0, warnings=0, infos=0),
        "offline": True,
        "hints": (),
        "cross_file_coordinates": (),
    }
    defaults.update(overrides)
    return CombinedResult(**defaults)  # type: ignore[arg-type]


class TestPerFindingCategory:
    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.parametrize(
        "rule_id,expected",
        [
            ("CORE:S:0001", "structure"),
            ("CORE:D:0002", "direction"),
            ("CORE:C:0053", "coherence"),
            ("CORE:E:0004", "efficiency"),
            ("CORE:M:0001", "maintenance"),
            ("CORE:G:0001", "governance"),
            ("CLAUDE:S:0012", "structure"),
        ],
    )
    def test_category_derived_from_rule_id(self, rule_id: str, expected: str) -> None:
        from reporails_cli.core.platform.dto.diagnostics import FindingItem

        findings = (FindingItem(file="a.md", line=1, severity="error", rule=rule_id, message="x"),)
        data = format_combined_result(RunContext(), _result(findings=findings), _ROOT)
        entry = data["files"]["a.md"]["findings"][0]
        assert entry["category"] == expected
