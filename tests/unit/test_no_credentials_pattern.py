"""The credential rule's pattern: secret values that start with a symbol are caught, documented type fields are not."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from reporails_cli.core.lint.regex import run_checks
from reporails_cli.core.platform.config.run_context import RunContext
from tests.conftest import rules_from_checks

_CHECKS = Path(__file__).resolve().parents[2] / "framework" / "rules" / "core" / "no-credentials" / "checks.yml"


def _pattern() -> re.Pattern[str]:
    checks = yaml.safe_load(_CHECKS.read_text())["checks"]
    return re.compile(next(c["pattern-regex"] for c in checks if c["id"].endswith("pattern_check")))


_SK = "sk-live-" + "a" * 24
_GHP = "ghp_" + "b" * 36


def _scan(project: Path, *files: str) -> list[tuple[str, int]]:
    findings = run_checks(
        rules_from_checks([_CHECKS]),
        project,
        instruction_files=[project / f for f in files],
        git_ignored=None,
        expand_user=RunContext().expand_user,
    )
    return sorted((f.file, f.line) for f in findings if f.rule == "CORE:G:0002")
