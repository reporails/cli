"""`ails explain` and `ails rules -f md` agree on Pass / Fail example presence.

Both surfaces extract examples through `load_rule_examples`, and both name an
absent example block rather than omitting it silently.
"""

from __future__ import annotations

import pytest

from reporails_cli.formatters.text.rules import format_rule


@pytest.mark.subsys_diagnostic
@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.module("src/reporails_cli/formatters/text/rules.py")
def test_explain_names_absent_examples() -> None:
    """A rule with no parseable Pass / Fail is named as such, not silently omitted."""
    out = format_rule("CORE:S:0001", {"title": "X", "examples": {"pass": None, "fail": None}})
    assert "this rule has no Pass / Fail examples" in out
