"""Data models for the rule-test harness.

The dataclasses the harness threads through discovery, running, scoring, and
linting.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path

from reporails_cli.core.discovery.walk import list_dir
from reporails_cli.core.platform.dto.lint import RuleInfo

CASE_PREFIXES = ("pass-", "fail-")
_FIXTURE_EXCLUDES = frozenset({".gitkeep", ".DS_Store"})


class HarnessStatus(str, Enum):
    """Rule-level harness outcomes."""

    PASSED = "passed"
    FAILED = "failed"
    NOT_IMPLEMENTED = "not_implemented"
    NO_FIXTURES = "no_fixtures"
    SKIPPED = "skipped"


def has_pass_fixture(rule: RuleInfo) -> bool:
    """Whether the rule has a non-empty pass fixture directory."""
    d = rule.rule_dir / "tests" / "pass"
    return d.is_dir() and bool(list_dir(str(d)))


def has_fail_fixture(rule: RuleInfo) -> bool:
    """Whether the rule has a non-empty fail fixture directory."""
    d = rule.rule_dir / "tests" / "fail"
    return d.is_dir() and bool(list_dir(str(d)))


def fixture_cases(rule: RuleInfo) -> tuple[list[tuple[str, Path]], list[str]]:
    """Split `tests/cases/` into runnable and unrunnable entries.

    Returns `(runnable, not_run)`: `runnable` is `(name, directory)` for each non-empty
    `pass-*` / `fail-*` directory, sorted by name; `not_run` names every other entry.
    """
    cases_dir = rule.rule_dir / "tests" / "cases"
    runnable: list[tuple[str, Path]] = []
    not_run: list[str] = []
    if not cases_dir.is_dir():
        return runnable, not_run
    for entry in sorted(list_dir(str(cases_dir)) or (), key=lambda e: e.name):
        if entry.name in _FIXTURE_EXCLUDES:
            continue
        if entry.is_dir and entry.name.startswith(CASE_PREFIXES) and list_dir(entry.path):
            runnable.append((entry.name, Path(entry.path)))
        else:
            not_run.append(entry.name)
    return runnable, not_run


def has_cases(rule: RuleInfo) -> bool:
    """Whether the rule has any runnable `tests/cases/pass-*` or `fail-*` directory."""
    return bool(fixture_cases(rule)[0])


def missed_violation_message(label: str) -> str:
    """The line for a fail fixture (`label` `fail`, else `case <name>`) no check detected a violation in."""
    what = "Fail fixture" if label == "fail" else f"Case {label[len('case ') :]}"
    return f"{what}: no check detected a violation"


def fixtures_of(rule: RuleInfo) -> list[tuple[str, str, Path]]:
    """`(label, kind, directory)` for every fixture the rule runs: pass, fail, then each named case."""
    fixtures: list[tuple[str, str, Path]] = []
    if has_pass_fixture(rule):
        fixtures.append(("pass", "pass", rule.rule_dir / "tests" / "pass"))
    if has_fail_fixture(rule):
        fixtures.append(("fail", "fail", rule.rule_dir / "tests" / "fail"))
    for name, case_dir in fixture_cases(rule)[0]:
        fixtures.append((f"case {name}", "pass" if name.startswith("pass-") else "fail", case_dir))
    return fixtures
