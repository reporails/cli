"""Tests for core/rule_runner.py — M-probe dispatch."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import load_run_exclusions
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

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_scoped_skips_project_shape_rule(self, dev_rules_dir: Path, level1_project: Path) -> None:
        """A single-file scoped run must not fire CORE:S:0010 (project needs ≥2 files)."""
        from reporails_cli.core.discovery.agents import get_all_instruction_files
        from reporails_cli.core.lint.rule_runner import run_m_probes

        files = get_all_instruction_files(RunContext(), level1_project)
        if not files:
            pytest.skip("No instruction files in fixture")
        unscoped = {
            f.rule
            for f in run_m_probes(
                RunContext(),
                level1_project,
                files,
                scoped=False,
                exclusions=load_run_exclusions(RunContext().project_config(level1_project), level1_project),
            )
        }
        scoped = {
            f.rule
            for f in run_m_probes(
                RunContext(),
                level1_project,
                files,
                scoped=True,
                exclusions=load_run_exclusions(RunContext().project_config(level1_project), level1_project),
            )
        }
        assert "CORE:S:0010" in unscoped  # whole-project enforcement still fires
        assert "CORE:S:0010" not in scoped  # narrowed subset must not misfire
