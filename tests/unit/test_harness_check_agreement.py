"""`ails check` and `ails test` agree on which checks a rule runs: misnamed and chained checks."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import load_run_exclusions
from reporails_cli.core.lint.harness import run_harness
from reporails_cli.core.lint.mechanical.runner import run_mechanical_checks
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.lint import HarnessResult
from reporails_cli.core.platform.dto.models import Category, Check, ClassifiedFile, FileMatch, Rule, RuleType, Severity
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


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_ails_check_does_not_run_a_misnamed_mechanical_check(tmp_path: Path) -> None:
    rule = Rule(
        id="MYPACK:S:0001",
        title="T",
        category=Category.STRUCTURE,
        type=RuleType.MECHANICAL,
        severity=Severity.MEDIUM,
        match=FileMatch(),
        checks=[Check(id="MYPAK.S.0001.pattern", type="mechanical", check="file_exists")],
    )
    classified = [ClassifiedFile(path=tmp_path / "CLAUDE.md", file_type="main")]  # missing: file_exists fires

    violations = run_mechanical_checks(
        RunContext(),
        {rule.id: rule},
        tmp_path,
        classified,
        exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
    )

    assert violations == []


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_ails_test_fails_a_rule_whose_mechanical_check_is_misnamed(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    _package_rule(pkg, "kebab", "MYPACK:S:0001", "MYPAK.S.0001.pattern", _PATTERN)

    result = _result(tmp_path, pkg, "MYPACK:S:0001")

    assert result.status.value == "failed"
    assert "must start with 'MYPACK.S.0001.'" in result.messages[0]


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_check_carried_through_a_two_level_supersession_chain_is_not_misnamed(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    _package_rule(pkg, "a-base", "GPACK:S:0001", "GPACK.S.0001.kebab", _PATTERN)
    _package_rule(pkg, "b-mid", "GPACK:S:0002", "GPACK.S.0002.nocaps", "'^[^A-Z]*\\.md$'", "GPACK:S:0001")
    _package_rule(pkg, "c-top", "GPACK:S:0003", "GPACK.S.0003.short", "'^.{1,40}$'", "GPACK:S:0002")

    result = _result(tmp_path, pkg, "GPACK:S:0003")

    assert not any("must start with" in m for m in result.messages), result.messages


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


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_ails_check_and_ails_test_agree_a_misnamed_content_check_does_not_run(tmp_path: Path) -> None:
    """A `CLAUDE.md` without a Stack heading: `ails check` reports nothing for the misnamed check, and
    `ails test` fails the rule saying `ails check` does not run it."""
    from reporails_cli.core.lint.content_checker import run_content_checks
    from reporails_cli.core.platform.dto.ruleset import FileRecord, RulesetMap, RulesetSummary

    pkg = tmp_path / "pkg"
    rule = _content_rule(pkg)
    ruleset_map = RulesetMap(
        schema_version="1",
        embedding_model="none",
        generated_at="t",
        files=(FileRecord(path="CLAUDE.md", content_hash="sha256:a"),),
        atoms=(),
        summary=RulesetSummary(n_atoms=0, n_charged=0, n_neutral=0),
    )
    classified = [ClassifiedFile(path=Path("CLAUDE.md"), file_type="main")]

    findings = run_content_checks(ruleset_map, {rule.id: rule}, classified)
    result = _result(tmp_path, pkg, "QPACK:C:0001")

    assert findings == []
    assert result.status.value == "failed"
    assert "does not run it under QPACK:C:0001" in result.messages[0]
