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
    _agent_has_surface,
    _agent_hook_files,
    detect_features_filesystem,
    scan_for_target,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import Level
from reporails_cli.core.platform.policy.levels import determine_level_from_gates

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

    @pytest.mark.unit
    @pytest.mark.subsys_gates
    def test_skills_and_agents_without_rules_reach_l5(self, tmp_path: Path) -> None:
        _write(tmp_path, "CLAUDE.md", "# Project\n")
        _write(tmp_path, ".claude/skills/deploy/SKILL.md", SKILL)
        _write(tmp_path, ".claude/agents/reviewer.md", AGENT_MD)
        assert _level(tmp_path) == Level.L5


class TestCopilotReachesL6:
    """Red-first: a Copilot fixture with applyTo, skills, agents and hooks reaches
    at least L6 — previously capped at L2 (CORE gate read only Claude paths)."""

    @pytest.mark.unit
    @pytest.mark.subsys_gates
    def test_richest_copilot_layout_reaches_l6(self, tmp_path: Path) -> None:
        _write(tmp_path, ".github/copilot-instructions.md", "# Project\n")
        _write(
            tmp_path,
            ".github/instructions/python.instructions.md",
            '---\napplyTo: "**/*.py"\n---\n\nUse type hints.\n',
        )
        _write(tmp_path, ".github/skills/deploy/SKILL.md", SKILL)
        _write(tmp_path, ".github/agents/reviewer.agent.md", AGENT_MD)
        _write(
            tmp_path,
            ".github/hooks/pre.json",
            '{"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash": "./guard.sh"}]}}',
        )
        level = _level(tmp_path)
        assert level in (Level.L6, Level.L7), f"expected at least L6, got {level.value}"


class TestCodexAndAntigravityNestedScoping:
    """Codex and Antigravity: neither declares a `scope:
    path_scoped` file type (only Claude, Cursor, Copilot do); both scope
    instructions per directory through a nested on-demand instruction type
    instead (`nested_context`). L3 credit for those two now comes from a real
    nested instruction file below root, not a path-scoped rule file."""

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


class TestPerAgentSurfaceHelpers:
    """The surface helpers read each agent's own config.yml — not a Claude path."""

    @pytest.mark.unit
    @pytest.mark.subsys_gates
    def test_codex_dedicated_hooks_file_detected(self, tmp_path: Path) -> None:
        """Codex's hooks live in their own `.codex/hooks.json` — never read by the
        old Claude-only `.claude/hooks` / `.githooks` / settings.json check."""
        _write(tmp_path, ".codex/hooks.json", '{"hooks": {"PreToolUse": [{"matcher": "Bash"}]}}')
        assert _agent_hook_files(
            RunContext(), tmp_path, "codex", scan_for_target(RunContext().project_config(tmp_path), tmp_path)
        ) == [tmp_path / ".codex/hooks.json"]

    @pytest.mark.unit
    @pytest.mark.subsys_gates
    def test_copilot_skills_dir_detected(self, tmp_path: Path) -> None:
        _write(tmp_path, ".github/skills/deploy/SKILL.md", SKILL)
        assert (
            _agent_has_surface(
                RunContext(),
                tmp_path,
                "copilot",
                "skills",
                scan_for_target(RunContext().project_config(tmp_path), tmp_path),
            )
            is True
        )


class TestLevelFollowsTheCheckedAgent:
    """One agent's hooks or memory never raise the level of a check for another."""

    @pytest.mark.unit
    @pytest.mark.subsys_gates
    def test_claude_hooks_folder_does_not_govern_a_codex_project(self, tmp_path: Path) -> None:
        _write(tmp_path, "AGENTS.md", "# Project\n")
        _write(tmp_path, ".claude/hooks/x.sh", "#!/bin/sh\nexit 0\n")
        codex_only = [detect_single_agent(RunContext(), tmp_path, "codex")]
        features = detect_features_filesystem(RunContext(), tmp_path, agents=codex_only)
        assert features.hook_files == ()
        assert determine_level_from_gates(features) != Level.L6
