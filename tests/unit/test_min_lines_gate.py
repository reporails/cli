"""Unit tests for the min_lines gate on deterministic checks."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.lint.regex.not_evaluated import rule_id_of
from reporails_cli.core.platform.dto.lint import CompiledCheck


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
