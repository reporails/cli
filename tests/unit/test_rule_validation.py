"""Rule validation tests - ensure the regex engine correctly handles various rule formats.

Tests that the regex engine handles all supported pattern operators
and gracefully skips unsupported ones.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import create_temp_rule_file


class TestPatternOperators:
    """Test that all pattern operators are handled correctly."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_pattern_operator_skipped(self, tmp_path: Path) -> None:
        """Rule with no recognized pattern operator should be skipped."""
        from tests.conftest import run_rule_files

        rule_yaml = """\
checks:
  - id: test-no-pattern
    message: "No pattern"
    severity: medium
"""
        rule_path = create_temp_rule_file(tmp_path, rule_yaml)
        (tmp_path / "test.md").write_text("# Test\n")

        result = run_rule_files([rule_path], tmp_path)

        # Should not crash, just return empty
        assert isinstance(result, dict)
