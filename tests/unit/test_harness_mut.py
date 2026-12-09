"""Mutation-kill tests for core.lint.harness — deterministic/violation paths.

Each test drives `run_rule` with a hand-built `RuleInfo` + fixtures whose correct
outcome a specific injected operator bug would flip (a wrong engine_ok default, a
mis-selected pattern rule, a swapped expect gate, a wrong violation/CheckRun
flag). The assertion reddens when that bug returns.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.harness import HarnessStatus, RuleInfo, fixture_mapper, run_rule
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import FileTypeDeclaration
from tests.fake_models import no_models

pytestmark = pytest.mark.module("src/reporails_cli/core/lint/harness.py")

# ── Helpers ──────────────────────────────────────────────────────────

_MAIN = [FileTypeDeclaration(name="main", patterns=("**/CLAUDE.md",), required=True, properties={})]


def _rule_dir(tmp_path: Path, slug: str) -> Path:
    d = tmp_path / "core" / slug
    d.mkdir(parents=True)
    return d


def _rule_md(rule_dir: Path, rule_id: str = "CORE:S:0001") -> None:
    """A registry-loadable rule.md; checks live only in checks.yml, as in the real rules."""
    (rule_dir / "rule.md").write_text(
        f"---\nid: {rule_id}\nslug: {rule_dir.name}\ntitle: T\ncategory: structure\n"
        "type: deterministic\nseverity: medium\nbacked_by: [x]\nmatch: {type: main}\n---\n# T\n\nBody.\n"
    )


def _pass(rule_dir: Path, content: str, name: str = "CLAUDE.md") -> None:
    d = rule_dir / "tests" / "pass"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(content)


def _fail(rule_dir: Path, content: str, name: str = "CLAUDE.md") -> None:
    d = rule_dir / "tests" / "fail"
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(content)


def _info(rule_dir: Path, checks: list[dict], rule_id: str = "CORE:S:0001") -> RuleInfo:
    return RuleInfo(
        rule_id=rule_id,
        slug=rule_dir.name,
        title="T",
        category="structure",
        checks=checks,
        rule_dir=rule_dir,
    )


def _det_check(check_id: str = "CORE.S.0001.check", expect: str = "absent") -> dict:
    return {
        "id": check_id,
        "type": "deterministic",
        "severity": "medium",
        "expect": expect,
        "pattern-regex": "x",
    }


def _checks_yml(rule_dir: Path, rules_yaml: str) -> None:
    (rule_dir / "checks.yml").write_text(rules_yaml)


def _one_pattern(check_id: str, pattern: str) -> str:
    return (
        "checks:\n"
        f"- id: {check_id}\n"
        "  message: m\n"
        "  severity: medium\n"
        "  paths:\n    include: ['**/*.md']\n"
        f"  pattern-regex: '{pattern}'\n"
    )


def _fail_run(result):
    return next(r for r in result.check_runs if r.fixture == "fail")


def _pass_run(result):
    return next(r for r in result.check_runs if r.fixture == "pass")


# ── expect gate (L297) ───────────────────────────────────────────────


# ── fail-fixture violation accounting (L227) + CheckRun flags ─────────


# ── content_query path (L300, L303, L336, L337) ──────────────────────


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_content_query_fail_fixture_finds_no_violation(tmp_path: Path) -> None:
    """content_query on a fail fixture is not a violation → FAILED
    (kills L337 False->True), and the run keeps the content_query message
    (kills L336 == -> !=)."""
    rd = _rule_dir(tmp_path, "cq-fail")
    _fail(rd, "# ok\n")
    check = {"id": "CORE.S.0001.cq", "type": "content_query", "severity": "medium"}
    result = run_rule(RunContext(), _info(rd, [check]), [], fixture_mapper(RunContext(), no_models()), frozenset())
    assert result.status == HarnessStatus.FAILED
    assert "content_query" in _fail_run(result).message


# ── unknown check type (L307, L339) ──────────────────────────────────


# ── What the rule's match selects, and which checks the rule runs ─────


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_fail_fixture_the_match_selects_nothing_in_is_not_a_violation(tmp_path: Path) -> None:
    """`expect: present` on a fail fixture with no file the rule selects is not a missing-pattern violation,
    and the check's run there is not a pass: the check never saw a file."""
    rd = _rule_dir(tmp_path, "misplaced-fail")
    _rule_md(rd)
    _fail(rd, "# Commands\n", name="NOTES.md")  # not a `type: main` file
    _checks_yml(rd, _one_pattern("CORE.S.0001.check", "Commands"))

    result = run_rule(
        RunContext(),
        _info(rd, [_det_check(expect="present")]),
        _MAIN,
        fixture_mapper(RunContext(), no_models()),
        frozenset(),
    )

    assert result.status == HarnessStatus.FAILED
    assert "no check detected a violation" in result.messages[0]
    run = _fail_run(result)
    assert not run.passed
    assert "main" in run.message
