"""Mutation-closing tests for `core/platform/rules/rules_query.py`."""

from __future__ import annotations



from reporails_cli.core.platform.dto.models import Category, Rule, RuleType, Severity


def _make_rule(rule_id: str) -> Rule:
    return Rule(
        id=rule_id,
        title=rule_id,
        slug=rule_id.lower().replace(":", "-"),
        category=Category.STRUCTURE,
        type=RuleType.MECHANICAL,
        severity=Severity.HIGH,
    )
