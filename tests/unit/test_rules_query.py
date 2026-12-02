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
    filter_rules_by_capability,
    filter_rules_by_severity,
    list_known_agents,
    sort_rules_for_authoring,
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
def test_list_known_agents_includes_claude_excludes_core() -> None:
    agents = list_known_agents(RunContext().rules_root())
    assert "claude" in agents
    assert "core" not in agents


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_list_known_agents_empty_when_dir_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(RunContext, "rules_root", lambda _self: tmp_path / "missing")
    assert list_known_agents(RunContext().rules_root()) == []


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_filter_by_capability_keeps_universal_rules() -> None:
    universal = _make_rule("CORE:S:9001", match=FileMatch())
    skill_only = _make_rule("CORE:S:9002", match=FileMatch(type="skills"))
    out = filter_rules_by_capability(RunContext().capabilities().vocabulary(), [universal, skill_only], "agent")
    ids = {r.id for r in out}
    assert "CORE:S:9001" in ids
    assert "CORE:S:9002" not in ids


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_filter_by_capability_specific_type() -> None:
    skill_rule = _make_rule("CORE:S:9003", match=FileMatch(type="skills"))
    agent_rule = _make_rule("CORE:S:9004", match=FileMatch(type="agents"))
    assert {
        r.id
        for r in filter_rules_by_capability(
            RunContext().capabilities().vocabulary(), [skill_rule, agent_rule], "skills"
        )
    } == {"CORE:S:9003"}
    # The word a user types resolves to the config key it names.
    assert {
        r.id
        for r in filter_rules_by_capability(RunContext().capabilities().vocabulary(), [skill_rule, agent_rule], "skill")
    } == {"CORE:S:9003"}
    assert {
        r.id
        for r in filter_rules_by_capability(RunContext().capabilities().vocabulary(), [skill_rule, agent_rule], "agent")
    } == {"CORE:S:9004"}


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_filter_by_capability_main_fold_strict() -> None:
    """`main` folds in `override` only — nested CLAUDE.md / child_instruction are separate capabilities."""
    main_rule = _make_rule("CORE:S:9005", match=FileMatch(type="main"))
    override = _make_rule("CORE:S:9006", match=FileMatch(type="override"))
    nested = _make_rule("CORE:S:9007", match=FileMatch(type="nested_context"))
    child = _make_rule("CORE:S:9008", match=FileMatch(type="child_instruction"))
    other = _make_rule("CORE:S:9009", match=FileMatch(type="skills"))
    out = filter_rules_by_capability(
        RunContext().capabilities().vocabulary(), [main_rule, override, nested, child, other], "main"
    )
    assert {r.id for r in out} == {"CORE:S:9005", "CORE:S:9006"}


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_filter_by_capability_list_type() -> None:
    multi = _make_rule("CORE:S:9008", match=FileMatch(type=["skills", "agents"]))
    assert len(filter_rules_by_capability(RunContext().capabilities().vocabulary(), [multi], "agents")) == 1


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_filter_by_severity_at_or_above() -> None:
    rules = [
        _make_rule("CORE:S:9100", severity=Severity.CRITICAL),
        _make_rule("CORE:S:9101", severity=Severity.HIGH),
        _make_rule("CORE:S:9102", severity=Severity.MEDIUM),
        _make_rule("CORE:S:9103", severity=Severity.LOW),
    ]
    out = filter_rules_by_severity(rules, Severity.HIGH)
    assert {r.id for r in out} == {"CORE:S:9100", "CORE:S:9101"}


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_sort_for_authoring_category_then_severity() -> None:
    rules = [
        _make_rule("CORE:G:0001", category=Category.GOVERNANCE, severity=Severity.CRITICAL),
        _make_rule("CORE:S:0001", category=Category.STRUCTURE, severity=Severity.MEDIUM),
        _make_rule("CORE:S:0002", category=Category.STRUCTURE, severity=Severity.HIGH),
        _make_rule("CORE:D:0001", category=Category.DIRECTION, severity=Severity.LOW),
    ]
    assert [r.id for r in sort_rules_for_authoring(rules)] == [
        "CORE:S:0002",
        "CORE:S:0001",
        "CORE:D:0001",
        "CORE:G:0001",
    ]


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_sort_stable_by_id() -> None:
    rules = [
        _make_rule("CORE:S:0002", category=Category.STRUCTURE, severity=Severity.HIGH),
        _make_rule("CORE:S:0001", category=Category.STRUCTURE, severity=Severity.HIGH),
    ]
    assert [r.id for r in sort_rules_for_authoring(rules)] == ["CORE:S:0001", "CORE:S:0002"]
