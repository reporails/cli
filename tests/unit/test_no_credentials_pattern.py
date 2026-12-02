"""The credential rule's pattern: secret values that start with a symbol are caught, documented type fields are not."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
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


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_every_secret_line_is_reported_in_one_run(tmp_path: Path) -> None:
    lines = [
        "# Notes",
        "",
        "intro",
        "",
        f'api_key = "{_SK}"',
        "",
        "text",
        "",
        f"The token is {_GHP}.",
        "",
        'password: "hunter2hunter2"',
    ]
    (tmp_path / "CLAUDE.md").write_text("\n".join(lines) + "\n")
    assert _scan(tmp_path, "CLAUDE.md") == [("CLAUDE.md", 5), ("CLAUDE.md", 9), ("CLAUDE.md", 11)]


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_secret_in_imported_file_is_reported_on_the_imported_file(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "more.md").write_text(f'# More\n\ntext\n\napi_key = "{_SK}"\n')
    (tmp_path / "CLAUDE.md").write_text(f"# Project\n\n@docs/more.md\n\nThe token is {_GHP}.\n")
    assert _scan(tmp_path, "CLAUDE.md") == [("CLAUDE.md", 5), ("docs/more.md", 5)]


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_secret_in_file_also_scanned_directly_is_reported_once(tmp_path: Path) -> None:
    (tmp_path / "more.md").write_text(f'api_key = "{_SK}"\n')
    (tmp_path / "CLAUDE.md").write_text("@more.md\n")
    assert _scan(tmp_path, "CLAUDE.md", "more.md") == [("more.md", 1)]
