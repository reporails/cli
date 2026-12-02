"""Tests for core/rule_runner.py — M-probe dispatch."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext


class TestRunMProbes:
    """Verify run_m_probes dispatches mechanical and deterministic checks."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_agent_loads_only_core(self, dev_rules_dir: Path, level2_project: Path) -> None:
        """Without agent param, only CORE rules load — no agent-specific rules."""
        from reporails_cli.core.platform.rules.registry import load_rules

        rules = load_rules(RunContext(), project=RunContext().configured_root(level2_project))
        assert all(not k.startswith("CLAUDE:") for k in rules)
