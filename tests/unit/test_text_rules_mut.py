"""Mutation-closing tests for `formatters/text/rules.py`."""

from __future__ import annotations

import pytest

from reporails_cli.formatters.text.rules import format_rule


@pytest.mark.subsys_diagnostic
@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.module("src/reporails_cli/formatters/text/rules.py")
def test_only_pass_example_still_rendered() -> None:
    """A rule with a Pass example but no Fail must still render the Pass block.

    Kills the `not pass and not fail -> or` mutant: with `or`, the "no examples"
    branch fires whenever either side is missing, so a real Pass example is
    dropped and replaced by the "none" line.
    """
    out = format_rule(
        "CORE:S:0001",
        {"title": "X", "examples": {"pass": "GOOD_EXAMPLE_BODY", "fail": None}},
    )
    assert "GOOD_EXAMPLE_BODY" in out
    assert "this rule has no Pass / Fail examples" not in out
