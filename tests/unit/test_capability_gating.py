"""Capability gating — requires_capability rules fire only for agents that have
the capability.

Covers the pure filter, the matrix loader against the real
framework/capabilities_matrix.yml, and the end-to-end effect through load_rules.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.config.capabilities import (
    agent_capabilities,
    load_capability_matrix,
)
from reporails_cli.core.platform.dto.models import Category, FileMatch, Rule, RuleType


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

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_agent_capabilities_case_insensitive(self) -> None:
        assert agent_capabilities("CLAUDE") == agent_capabilities("claude")

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_memory_capable_vs_not(self) -> None:
        assert "memory" in (agent_capabilities("claude") or frozenset())
        assert "memory" not in (agent_capabilities("aider") or frozenset())

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_unknown_agent_returns_none(self) -> None:
        assert agent_capabilities("not-a-real-agent") is None

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty_agent_returns_none(self) -> None:
        assert agent_capabilities("") is None
