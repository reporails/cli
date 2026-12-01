"""YAML rule file → compiled regex checks."""

from __future__ import annotations

from collections.abc import Iterable

from reporails_cli.core.lint.regex.not_evaluated import rule_id_of
from reporails_cli.core.platform.contract.rule_pattern import compile_rule_pattern
from reporails_cli.core.platform.dto.diagnostics import FindingSeverity
from reporails_cli.core.platform.dto.lint import CompiledCheck, CompiledRuleSet, parent_rule_id
from reporails_cli.core.platform.dto.models import Check, Rule, Severity


def display_severity(raw: str) -> FindingSeverity:
    """Normalize a severity to the display vocabulary (`error` / `warning` / `info`).

    `Rule.severity` and `Check.severity` carry the SARIF-adjacent
    `critical`/`high`/`medium`/`low`/`info` vocabulary; the merger and
    text formatters only count `error`/`warning`/`info`.
    """
    if raw in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if raw in (Severity.LOW, Severity.INFO):
        return "info"
    return "warning"


def compile_check(check: Check, rule_id: str) -> CompiledCheck:
    """Compile a deterministic check into a CompiledCheck that runs under the rule `rule_id`, with its reporting flags.

    A check that forbids something (`expect: absent`) reports every match; `follow_imports: true`
    makes a check read imported text as well; `min_lines` gates it to files of at least that length;
    `entry_only: true` limits it to a skill's entry file.
    """
    positive: list[str] = []
    negative: list[str] = []
    if check.pattern_regex is not None:
        positive = [check.pattern_regex]
    elif check.patterns:
        positive = [item.pattern_regex for item in check.patterns if item.pattern_regex is not None]
        negative = [item.pattern_not_regex for item in check.patterns if item.pattern_not_regex is not None]
    return CompiledCheck(
        id=check.id,
        rule_id=rule_id,
        message=check.message,
        severity=display_severity(check.severity.value if check.severity else "warning"),
        patterns=tuple(compile_rule_pattern(text) for text in positive),
        negative_patterns=tuple(compile_rule_pattern(text) for text in negative),
        either_patterns=tuple(compile_rule_pattern(item.pattern_regex) for item in check.pattern_either or []),
        path_includes=tuple(check.paths.include) if check.paths else (),
        every_match=check.expect == "absent",
        follow_imports=check.follow_imports,
        min_lines=check.min_lines or 0,
        entry_only=check.entry_only,
    )


def is_own_check(rule_id: str, check_id: str) -> bool:
    """Whether `check_id` is a check of rule `rule_id`: its first three dotted parts name the rule."""
    return rule_id_of(check_id) == rule_id


def checks_run(rule_id: str, checks: Iterable[Check], parent_id: str) -> list[Check]:
    """The checks rule `rule_id` runs among `checks`, the ones it carries.

    A check runs under the rule its id names, and under a rule whose parent (`parent_id`, the rule it
    supersedes or inherits) its id names: the rule carries it from that parent, whatever its type. This
    is the one place that decides which of a rule's checks run.
    """
    return [
        check
        for check in checks
        if is_own_check(rule_id, check.id) or (parent_id != "" and is_own_check(parent_id, check.id))
    ]


def compile_rules(rules: Iterable[Rule]) -> CompiledRuleSet:
    """Compile each rule's deterministic checks into a CompiledRuleSet."""
    return CompiledRuleSet(
        checks=[
            compile_check(check, rule.id)
            for rule in rules
            for check in checks_run(rule.id, rule.checks, parent_rule_id(rule))
            if check.type == "deterministic"
        ]
    )
