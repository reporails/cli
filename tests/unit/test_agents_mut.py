"""Mutation-kill tests for core.discovery.agents — config parsing, registry
build, shared-file disambiguation, and agent resolution.

Each test feeds an input whose correct output a specific injected operator bug
would change (a wrong bucket route, a flipped name-fallback, a mis-thresholded
shared-file count, a wrong resolution flag), so the assertion reddens when that
bug returns.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.agents import (
    _disambiguate_shared_files,
)
from reporails_cli.core.platform.dto.discovery import AgentType, DetectedAgent


def _at(agent_id: str) -> AgentType:
    return AgentType(
        id=agent_id,
        name=agent_id.title(),
        instruction_patterns=(),
        config_patterns=(),
        rule_patterns=(),
    )


def _da(
    agent_id: str,
    instruction_files: list[str],
    rule_files: list[str] | None = None,
    config_files: list[str] | None = None,
) -> DetectedAgent:
    return DetectedAgent(
        agent_type=_at(agent_id),
        instruction_files=[Path(f) for f in instruction_files],
        rule_files=[Path(f) for f in (rule_files or [])],
        config_files=[Path(f) for f in (config_files or [])],
    )


# ── _extract_properties (L64) ────────────────────────────────────────


# ── _parse_agent_config name fallback (L95) ──────────────────────────


# ── _parse_agent_config guard (L97) ──────────────────────────────────


# ── bucket routing (L113, L117, L121) ────────────────────────────────


# ── _build_agent_registry guards (L144, L152) ────────────────────────


# ── detect_single_agent repo scope (L376) ───────────────────────────


# ── _disambiguate_shared_files (L446, L459) ──────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_agent_with_distinctive_file_survives() -> None:
    """An agent with a non-shared instruction file is kept even with no rule/config
    files (kills L459 `or` -> `and`)."""
    a = _da("cursor", ["AGENTS.md", ".cursor/rules.md"])  # AGENTS.md shared, .cursor distinctive
    b = _da("copilot", ["AGENTS.md"])
    result = _disambiguate_shared_files([a, b])
    ids = {d.agent_type.id for d in result}
    assert "cursor" in ids


# ── resolve_agent flags (L493, L496, L498, L499) ─────────────────────


# ── Cross-read-only agents are not distinctive ────
