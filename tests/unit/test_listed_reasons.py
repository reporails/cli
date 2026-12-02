"""The cli's own sentence for each listed reason code."""

from __future__ import annotations

import pytest

from reporails_cli.formatters.listed_reasons import _LISTED_REASONS, listed_reason_text


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
def test_unknown_code_gets_a_neutral_fallback() -> None:
    assert listed_reason_text("not-a-code") == listed_reason_text("")
    assert listed_reason_text("not-a-code") not in _LISTED_REASONS.values()
