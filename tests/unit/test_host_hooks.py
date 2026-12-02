"""Host hooks: the fingerprint of the hooks in a project, and the ones that can intercept heal's file access."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from reporails_cli.core.discovery.agents import detect_agents
from reporails_cli.core.discovery.features import detect_features_filesystem
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.platform import CombinedResult
from reporails_cli.core.platform.dto.results import HookEntry
from reporails_cli.formatters.host_hooks import host_hooks_field
from reporails_cli.formatters.mcp import bound_validate_payload

HUB_SETTINGS = {
    "permissions": {"deny": ["Read(./.env)"]},
    "hooks": {
        "PreToolUse": [
            {"matcher": "Edit|Write", "hooks": [{"type": "command", "command": "$CLAUDE_PROJECT_DIR/guard.sh"}]},
            {"matcher": "Read", "hooks": [{"type": "command", "command": "$CLAUDE_PROJECT_DIR/secrets.sh"}]},
        ],
        "PostToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "fmt.sh"}]}],
    },
}


def _write(root: Path, rel: str, body: Any) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body if isinstance(body, str) else json.dumps(body), encoding="utf-8")


def _hooks(root: Path) -> tuple[HookEntry, ...]:
    return detect_features_filesystem(RunContext(), root, agents=detect_agents(RunContext(), root)).hooks


def _entry(agent: str, event: str, matcher: str) -> HookEntry:
    return HookEntry(agent, event, matcher, "project", "f.json")


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_a_dedicated_hooks_file_with_no_entries_still_counts_for_the_level(tmp_path: Path) -> None:
    _write(tmp_path, "AGENTS.md", "# Project\n")
    _write(tmp_path, ".codex/hooks.json", {"hooks": {}})
    features = detect_features_filesystem(RunContext(), tmp_path, agents=detect_agents(RunContext(), tmp_path))
    assert features.hooks == ()
    assert features.hook_files == (tmp_path / ".codex/hooks.json",)


def _combined(root: Path) -> CombinedResult:
    return CombinedResult(hooks=_hooks(root))


def _field(hooks: list[HookEntry]) -> dict[str, Any]:
    """The `host_hooks` reply field of `hooks`, each hook's agent config read from the run."""
    run = RunContext()
    return host_hooks_field(hooks, {hook.agent: run.rules().config(hook.agent) for hook in hooks})


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_bounded_validate_reply_keeps_host_hooks() -> None:
    hooks = [{"agent": "claude", "event": "PreToolUse", "matcher": "Read", "tools": ["Read"]}]
    files = {f"f{i}.md": {"count": 1, "findings": [{"rule": "r", "line": 1}]} for i in range(40)}
    bounded = bound_validate_payload(RunContext(), {"files": files, "level": "L2", "host_hooks": hooks})
    assert bounded["host_hooks"] == hooks
    assert bound_validate_payload(RunContext(), {"files": {}, "host_hooks": hooks})["host_hooks"] == hooks
