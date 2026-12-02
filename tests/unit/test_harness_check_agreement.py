"""`ails check` and `ails test` agree on which checks a rule runs: misnamed and chained checks."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.lint.harness import run_harness
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.lint import HarnessResult
from reporails_cli.core.platform.dto.models import Category, Check, FileMatch, Rule, RuleType, Severity
from tests.fake_models import no_models
from tests.unit.test_harness import _copy_rules

_PATTERN = "'^[a-z][a-z0-9-]*\\.md$'"


def _package_rule(pkg: Path, slug: str, rule_id: str, check_id: str, pattern: str, parent: str = "") -> None:
    rule_dir = pkg / "core" / slug
    for kind, name in (("pass", "testing.md"), ("fail", "BadName.md")):
        fixture = rule_dir / "tests" / kind / ".claude" / "rules"
        fixture.mkdir(parents=True)
        (fixture / name).write_text("# T\n\nRun `pytest tests/` before every commit to `main`.\n")
    supersedes = f"supersedes: {parent}\n" if parent else ""
    (rule_dir / "rule.md").write_text(
        f"---\nid: {rule_id}\nslug: {slug}\ntitle: T {slug}\ncategory: structure\ntype: mechanical\n"
        f"severity: medium\nmatch: {{type: rules}}\n{supersedes}---\n# T\n\nRule files use lowercase names.\n"
    )
    (rule_dir / "checks.yml").write_text(
        f"checks:\n- id: {check_id}\n  type: mechanical\n  check: filename_matches_pattern\n"
        f"  args:\n    pattern: {pattern}\n  message: bad name\n"
    )


def _result(tmp_path: Path, pkg: Path, rule_id: str) -> HarnessResult:
    root = _copy_rules(tmp_path)
    results = run_harness(RunContext(), root, package_roots=[pkg], models=no_models())
    return next(r for r in results if r.rule_id == rule_id)


def _content_rule(pkg: Path) -> Rule:
    """Package rule `QPACK:C:0001` whose content check id names `QPAK`, not the rule."""
    rule_dir = pkg / "core" / "stack"
    for kind, text in (("pass", "# P\n\n## Stack\n\nPython.\n"), ("fail", "# P\n\nNothing.\n")):
        fixture = rule_dir / "tests" / kind
        fixture.mkdir(parents=True)
        (fixture / "CLAUDE.md").write_text(text)
    (rule_dir / "rule.md").write_text(
        "---\nid: QPACK:C:0001\nslug: stack\ntitle: Stack\ncategory: coherence\ntype: mechanical\n"
        "severity: medium\nmatch: {type: main}\n---\n# Stack\n\nDeclare the stack.\n"
    )
    (rule_dir / "checks.yml").write_text(
        "checks:\n- id: QPAK.C.0001.content_check\n  type: content_query\n  query: has_heading_matching\n"
        "  args:\n    terms: [Stack]\n    message: missing stack heading\n  expect: present\n"
    )
    check = Check(
        id="QPAK.C.0001.content_check",
        type="content_query",
        query="has_heading_matching",
        args={"terms": ["Stack"], "message": "missing stack heading"},
        expect="present",
    )
    return Rule(
        id="QPACK:C:0001",
        title="Stack",
        category=Category.COHERENCE,
        type=RuleType.MECHANICAL,
        severity=Severity.MEDIUM,
        match=FileMatch(type="main"),
        checks=[check],
    )
