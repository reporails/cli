"""A check whose pattern search ran out of time is unevaluated: no finding, and it is reported."""

from __future__ import annotations

from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console

from reporails_cli.core.lint.regex import matching, runner
from reporails_cli.core.lint.regex.not_evaluated import (
    PatternTimeoutError,
    not_evaluated_scope,
    record_not_evaluated,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.platform import CombinedResult, Omissions
from reporails_cli.formatters import json as json_formatter
from reporails_cli.formatters.text.not_evaluated import print_not_evaluated
from tests.conftest import rules_from_checks

_CHECKS = """\
checks:
- id: CORE.X.0001.needs-heading
  expect: present
  message: needs a heading
  pattern-regex: (?m)^# \\S
  type: deterministic
  severity: low
- id: CORE.X.0002.no-secret
  expect: absent
  message: secret found
  pattern-regex: SECRET
  type: deterministic
  severity: low
"""


def _project(tmp_path: Path, text: str) -> tuple[Path, Path]:
    (tmp_path / "CLAUDE.md").write_text(text, encoding="utf-8")
    yml = tmp_path / "checks.yml"
    yml.write_text(_CHECKS, encoding="utf-8")
    return yml, tmp_path


def _run(yml: Path, root: Path) -> list[object]:
    return runner.run_checks(
        rules_from_checks([yml]),
        root,
        instruction_files=[root / "CLAUDE.md"],
        git_ignored=None,
        expand_user=RunContext().expand_user,
    )


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_scopes_nest_without_leaking() -> None:
    with not_evaluated_scope() as outer:
        record_not_evaluated("CORE:X:0001", "a.md")
        with not_evaluated_scope() as inner:
            record_not_evaluated("CORE:X:0002", "b.md")
        record_not_evaluated("CORE:X:0003", "c.md")
    assert inner == [("CORE:X:0002", "b.md")]
    assert outer == [("CORE:X:0001", "a.md"), ("CORE:X:0003", "c.md")]


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_json_envelope_lists_not_evaluated(tmp_path: Path) -> None:
    empty = json_formatter.format_combined_result(RunContext(), CombinedResult(), tmp_path)
    assert empty["not_evaluated"] == []
    result = CombinedResult(omissions=Omissions(not_evaluated=(("CORE:C:0037", "docs/big.md"),)))
    data = json_formatter.format_combined_result(RunContext(), result, tmp_path)
    assert data["not_evaluated"] == [
        {"kind": "check", "rule": "CORE:C:0037", "file": "docs/big.md", "reason": "timeout"}
    ]


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_text_line_is_dim_and_only_when_present() -> None:
    quiet = Console(file=StringIO(), width=200, force_terminal=False)
    print_not_evaluated(quiet, ())
    assert quiet.file.getvalue() == ""  # type: ignore[attr-defined]

    buf = StringIO()
    print_not_evaluated(Console(file=buf, width=200, force_terminal=False), (("CORE:C:0037", "docs/big.md"),))
    assert "Not evaluated in docs/big.md: CORE:C:0037 — the check did not finish in time" in buf.getvalue()


def _timeout_on(*needles: str, fn: str) -> object:
    real = getattr(matching, fn)

    def _wrapped(pat: object, content: str) -> object:
        if any(n in getattr(pat, "pattern", "") for n in needles):
            raise PatternTimeoutError("forced")
        return real(pat, content)

    return _wrapped
