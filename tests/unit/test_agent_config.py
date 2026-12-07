"""Unit tests for agent config loading, excludes, and overrides."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from reporails_cli.core.discovery.agents import (
    _disambiguate_codex_generic,
    get_known_agents,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.discovery import DetectedAgent
from reporails_cli.core.platform.dto.models import Category, Check, Rule, RuleType, Severity

# =============================================================================
# agent_config_at tests
# =============================================================================


# =============================================================================
# _apply_agent_overrides tests
# =============================================================================


def _make_rule(rule_id: str, checks: list[Check], severity: Severity = Severity.MEDIUM) -> Rule:
    """Helper to create a Rule with given checks."""
    return Rule(
        id=rule_id,
        title=f"Rule {rule_id}",
        category=Category.STRUCTURE,
        type=RuleType.DETERMINISTIC,
        severity=severity,
        checks=checks,
    )


# =============================================================================
# load_rules agent integration tests
# =============================================================================


# =============================================================================
# Prefix-based namespace filtering tests
# =============================================================================


# =============================================================================
# Glob exclude unit tests (fnmatch behavior)
# =============================================================================


# =============================================================================
# auto_detect_agent tests
# =============================================================================


def _detected(agent_id: str, files: list[str] | None = None) -> DetectedAgent:
    """Create a DetectedAgent stub for a known agent."""
    return DetectedAgent(
        agent_type=get_known_agents(RunContext())[agent_id],
        instruction_files=[Path(f) for f in files] if files else [],
    )


# =============================================================================
# Codex/generic disambiguation tests
# =============================================================================


def _make_detected(agent_id: str, instruction_files: list[str], config_files: list[str] | None = None) -> DetectedAgent:
    """Create a DetectedAgent with instruction and config files."""
    return DetectedAgent(
        agent_type=get_known_agents(RunContext())[agent_id],
        instruction_files=[Path(f) for f in instruction_files],
        config_files=[Path(f) for f in (config_files or [])],
    )


class TestCodexGenericDisambiguation:
    """Three-tier codex/generic disambiguation on AGENTS.md projects."""

    @pytest.mark.subsys_discovery
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.module("src/reporails_cli/core/discovery/agents.py")
    def test_tier3_global_config_plus_gitignore(self, tmp_path: Path) -> None:
        """~/.codex/config.toml + .codex in .gitignore → codex (assumed)."""
        (tmp_path / ".gitignore").write_text(".codex/\n")
        detected = [
            _make_detected("codex", ["AGENTS.md"]),
            _make_detected("generic", ["AGENTS.md"]),
        ]
        with patch("reporails_cli.core.discovery.agents.Path.home", return_value=tmp_path / "fakehome"):
            # No global config → should NOT pick codex
            result = _disambiguate_codex_generic(RunContext().home().user_home, detected, tmp_path)
            assert {a.agent_type.id for a in result} == {"generic"}

            # Create global config → should pick codex
            (tmp_path / "fakehome" / ".codex").mkdir(parents=True)
            (tmp_path / "fakehome" / ".codex" / "config.toml").write_text("")
            result = _disambiguate_codex_generic(RunContext().home().user_home, detected, tmp_path)
            assert {a.agent_type.id for a in result} == {"codex"}
