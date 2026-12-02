"""Unit tests for `core/platform/rules/rules_query.py`."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import (
    Category,
    FileMatch,
    Rule,
    RuleType,
    Severity,
)
from reporails_cli.core.platform.rules.rules_query import (
    find_rule_by_id,
    load_all_rules,
    rule_severity,
    rules_for_capability,
)


def _make_rule(
    rule_id: str,
    *,
    category: Category = Category.STRUCTURE,
    severity: Severity = Severity.HIGH,
    match: FileMatch | None = None,
    md_path: Path | None = None,
) -> Rule:
    return Rule(
        id=rule_id,
        title=rule_id,
        slug=rule_id.lower().replace(":", "-"),
        category=category,
        type=RuleType.MECHANICAL,
        severity=severity,
        match=match,
        md_path=md_path,
    )


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_load_all_rules_includes_core() -> None:
    rules = load_all_rules(RunContext())
    assert any(r.id.startswith("CORE:") for r in rules)


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_load_all_rules_with_agent_filters_namespace() -> None:
    rules = load_all_rules(RunContext(), agents=["claude"])
    prefixes = {r.id.split(":")[0] for r in rules}
    assert prefixes <= {"CORE", "CLAUDE"}


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_rules_for_capability_composite() -> None:
    rules = rules_for_capability(RunContext(), "skill", agents=["claude"])
    assert len(rules) > 0
    assert rules[0].category == Category.STRUCTURE


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_find_rule_by_id() -> None:
    assert find_rule_by_id(RunContext(), "CORE:S:0024") is not None
    assert find_rule_by_id(RunContext(), "CORE:S:9999") is None


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
def test_rule_severity_is_a_bundled_rules_severity_and_empty_when_unknown() -> None:
    bundled = load_all_rules(RunContext())[0]
    assert rule_severity(RunContext(), bundled.id) == bundled.severity.value
    assert rule_severity(RunContext(), "CORE:Z:9999") == ""
