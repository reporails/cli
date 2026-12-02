"""Unit tests for the min_lines gate on deterministic checks."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.regex.compiler import compile_rules
from reporails_cli.core.lint.regex.not_evaluated import rule_id_of
from reporails_cli.core.platform.dto.lint import CompiledCheck
from tests.conftest import rules_from_checks


def _write_yml(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    return path


def _check(check_id: str, *, message: str = "", min_lines: int = 0, every_match: bool = False) -> CompiledCheck:
    """A compiled check carrying only what the expect findings read."""
    return CompiledCheck(
        id=check_id,
        rule_id=rule_id_of(check_id),
        message=message,
        severity="warning",
        patterns=(),
        negative_patterns=(),
        either_patterns=(),
        path_includes=(),
        every_match=every_match,
        min_lines=min_lines,
    )


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_compiled_check_carries_min_lines(tmp_path: Path) -> None:
    yml = _write_yml(
        tmp_path / "checks.yml",
        "checks:\n"
        "- id: CORE.S.0013.pattern_check\n"
        "  type: deterministic\n"
        "  pattern-regex: 'x'\n"
        "  expect: present\n"
        "  min_lines: 30\n"
        "  message: missing scope\n",
    )
    (check,) = compile_rules(rules_from_checks([yml])).checks
    assert check.every_match is False
    assert check.message == "missing scope"
    assert check.min_lines == 30


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_compiled_check_defaults_missing_min_lines_to_zero(tmp_path: Path) -> None:
    yml = _write_yml(
        tmp_path / "checks.yml",
        "checks:\n"
        "- id: CORE.S.0001.pattern\n"
        "  type: deterministic\n"
        "  pattern-regex: 'x'\n"
        "  expect: present\n"
        "  message: m\n",
    )
    (check,) = compile_rules(rules_from_checks([yml])).checks
    assert check.min_lines == 0  # absent = no gate
