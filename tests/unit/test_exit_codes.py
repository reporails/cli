"""Regex engine behavior tests - ensure the regex engine handles edge cases correctly.

The regex engine must:
- Return valid SARIF structure for all inputs
- Return empty results for non-matching rules
- Return results for matching rules
- Handle invalid/missing rules gracefully
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import create_temp_rule_file


class TestRegexEngineResults:
    """Test that regex engine returns correct results."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_invalid_rule_handled_gracefully(
        self,
        tmp_path: Path,
    ) -> None:
        """Invalid/incomplete rules should not crash, just be skipped."""
        from tests.conftest import run_rule_files

        bad_yaml = """\
checks:
  - id: bad-rule
    # Missing message, severity, pattern
"""
        rule_path = create_temp_rule_file(tmp_path, bad_yaml)
        (tmp_path / "test.md").write_text("# Test\n")

        result = run_rule_files([rule_path], tmp_path)

        assert isinstance(result, dict), "Should return dict even on invalid rules"
        assert "runs" in result
        # Should succeed, just with no results for .rs filter on .md files
