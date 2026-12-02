"""Discovery finds a file only when the agent would open it by its documented name."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.discovery.agents import detect_agents
from reporails_cli.core.discovery.features import detect_features_filesystem
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import Level
from reporails_cli.core.platform.policy.levels import determine_level_from_gates

CASES = [("claude", "CLAUDE.md", "docs"), ("codex", "AGENTS.md", "pkg")]


def _write(root: Path, rel: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("# Notes\n\nRun the tests before committing.\n", encoding="utf-8")


def _marker(root: Path, agent: str) -> None:
    (root / f".{agent}").mkdir()
    (root / f".{agent}" / "config.toml").write_text("# marker\n")


def _level(root: Path) -> Level:
    return determine_level_from_gates(
        detect_features_filesystem(RunContext(), root, agents=detect_agents(RunContext(), root))
    )


def _files(root: Path, agent: str) -> list[str]:
    return sorted(
        p.relative_to(root).as_posix()
        for a in detect_agents(RunContext(), root)
        if a.agent_type.id == agent
        for p in a.instruction_files
    )
