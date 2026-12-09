"""The text output's `Top rules` block labels each rule by what the rule is."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.formatters.text import scorecard


@dataclass
class _Finding:
    rule: str
    message: str
    severity: str = "warning"


@dataclass
class _Result:
    findings: tuple


def _render(result: _Result, width: int, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(scorecard, "get_term_width", lambda: width)
    monkeypatch.setattr(scorecard.console, "width", width)
    with scorecard.console.capture() as cap:
        scorecard._render_top_rules(RunContext(), result.findings)
    return cap.get()


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
@pytest.mark.module("src/reporails_cli/formatters/text/scorecard.py")
def test_a_cut_label_never_ends_inside_a_backticked_token(monkeypatch: pytest.MonkeyPatch) -> None:
    findings = (
        _Finding("CORE:Z:9999", "The command `pytest --maxfail=1 --disable-warnings -q tests/unit` hides output"),
    )
    out = _render(_Result(findings), 80, monkeypatch)
    row = next(line for line in out.splitlines() if "CORE:Z:9999" in line)
    assert row.count("`") % 2 == 0
    assert row.rstrip().endswith("…")
