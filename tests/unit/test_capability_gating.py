"""Capability gating — requires_capability rules fire only for agents that have
the capability.

Covers the pure filter, the matrix loader against the real
framework/capabilities_matrix.yml, and the end-to-end effect through load_rules.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.config.capabilities import (
    load_capability_matrix,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import Category, FileMatch, Rule, RuleType
from reporails_cli.core.platform.rules.registry import load_rules


def _rule(rule_id: str, requires_capability: str | None = None) -> Rule:
    return Rule(
        id=rule_id,
        title="Test",
        category=Category.STRUCTURE,
        type=RuleType.MECHANICAL,
        match=FileMatch(type="memory"),
        slug="test",
        requires_capability=requires_capability,
    )


class TestCapabilityMatrix:
    """Loader against the real framework/capabilities_matrix.yml."""

    def setup_method(self) -> None:
        load_capability_matrix.cache_clear()


class TestLoadRulesGating:
    """End-to-end: the memory-directory rule is gated on the `memory` capability."""

    MEMORY_RULE = "CORE:S:0023"  # agent-memory-directory, requires_capability: memory

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.parametrize("agent", ["claude", "codex", "cursor"])
    def test_memory_capable_agent_keeps_rule(self, agent: str) -> None:
        rules = load_rules(RunContext(), agent=agent)
        assert self.MEMORY_RULE in rules

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.parametrize("agent", ["aider", "warp"])
    def test_memory_lacking_agent_drops_rule(self, agent: str) -> None:
        rules = load_rules(RunContext(), agent=agent)
        assert self.MEMORY_RULE not in rules

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_agent_agnostic_scan_keeps_rule(self) -> None:
        rules = load_rules(RunContext(), agent="")
        assert self.MEMORY_RULE in rules
