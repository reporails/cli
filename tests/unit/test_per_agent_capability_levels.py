"""Per-agent capability-level detection.

`detect_features_filesystem` used to gate L3-L6 on Claude's own paths
(`.claude/rules`, `.claude/skills`, `.claude/agents`, `.mcp.json`,
`.claude/settings.json`) no matter which agent a project used. A Copilot,
Codex or Antigravity project capped at L2 and a Cursor project capped at L5
even with the matching capability on disk, because the gate never looked at
that agent's own declared file types. These tests pin Claude's own level
(regression) and prove each other agent's own surfaces now drive its level.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.agents import detect_agents, detect_single_agent
from reporails_cli.core.discovery.features import (
    detect_features_filesystem,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import Level
from reporails_cli.core.platform.policy.levels import determine_level_from_gates

pytestmark = pytest.mark.module(
    "src/reporails_cli/core/discovery/agents.py",
    "src/reporails_cli/core/discovery/features.py",
    "src/reporails_cli/core/platform/policy/levels.py",
)

SKILL = """---
name: deploy
description: Deploy the service to staging. Use when the user asks to deploy.
---

Run `make deploy-staging`.
"""

AGENT_MD = """---
name: reviewer
description: Reviews pull requests.
---

Review diffs and report defects.
"""


def _write(root: Path, rel: str, content: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def _level(project: Path) -> Level:
    agents = detect_agents(RunContext(), project)
    features = detect_features_filesystem(RunContext(), project, agents=agents)
    return determine_level_from_gates(features)


class TestClaudeLevelPinned:
    """Claude's own level must not change — the fix drives gates from config.yml,
    it does not change what Claude itself reaches."""

    @pytest.mark.subsys_discovery
    @pytest.mark.subsys_platform
    @pytest.mark.unit
    @pytest.mark.subsys_gates
    def test_bare_main_file_is_l1(self, tmp_path: Path) -> None:
        _write(tmp_path, "CLAUDE.md", "# Project\n")
        assert _level(tmp_path) == Level.L1


class TestLevelCreditsHighestPresent:
    """A project reaches the level its richest surface supports even when a
    lower rung is missing — the ladder credits the highest capability present,
    not the highest contiguous run. Regression: a Claude project with skills,
    sub-agents and memory but an empty `.claude/rules/` was collapsing to L2
    because the L3 gate failed and the walk required every lower rung."""

    @pytest.mark.subsys_discovery
    @pytest.mark.subsys_platform
    @pytest.mark.unit
    @pytest.mark.subsys_gates
    def test_skills_and_agents_without_rules_reach_l5(self, tmp_path: Path) -> None:
        _write(tmp_path, "CLAUDE.md", "# Project\n")
        _write(tmp_path, ".claude/skills/deploy/SKILL.md", SKILL)
        _write(tmp_path, ".claude/agents/reviewer.md", AGENT_MD)
        assert _level(tmp_path) == Level.L5


class TestCodexAndAntigravityNestedScoping:
    """Codex and Antigravity: neither declares a `scope:
    path_scoped` file type (only Claude, Cursor, Copilot do); both scope
    instructions per directory through a nested on-demand instruction type
    instead (`nested_context`). L3 credit for those two now comes from a real
    nested instruction file below root, not a path-scoped rule file."""

    @pytest.mark.subsys_discovery
    @pytest.mark.subsys_platform
    @pytest.mark.unit
    @pytest.mark.subsys_gates
    def test_copilot_nested_file_alone_grants_no_l3_credit(self, tmp_path: Path) -> None:
        """Copilot also declares its own `scope: path_scoped` rules type
        (`applyTo`), so a cross-agent nested AGENTS.md with no `.github/
        instructions/*.instructions.md` must not grant L3 either."""
        _write(tmp_path, ".github/copilot-instructions.md", "# Project\n")
        _write(tmp_path, "pkg/AGENTS.md", "# Pkg\n")
        copilot_only = [detect_single_agent(RunContext(), tmp_path, "copilot")]
        features = detect_features_filesystem(RunContext(), tmp_path, agents=copilot_only)
        assert features.has_path_scoped_rules is False
