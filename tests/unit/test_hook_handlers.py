"""Unit tests for the hook handler check: a parsed config, judged handler by handler."""

from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar


from reporails_cli.core.lint.mechanical.registry import MECHANICAL_CHECKS
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import ClassifiedFile

# The shapes the shipped rules describe, as `args`.
GROUPED = {"block": "hooks", "handlers": "grouped"}
DIRECT = {"block": "hooks", "handlers": "direct", "default_type": "command"}
NAMED = {"named_hooks": True, "handlers": "grouped", "default_type": "command"}

NEEDS_COMMAND = {"select": {"type": ["command"]}, "require": {"non_empty": ["command"]}, "message": "no command"}
NEEDS_TYPE = {
    "select": {"has": ["type", "command", "url", "prompt", "server", "tool"]},
    "require": {"type": ["command", "http", "mcp_tool", "prompt", "agent"]},
    "message": "no valid type",
}


def _run(tmp_path: Path, name: str, body: str, args: dict[str, Any]) -> list[tuple[str, str]]:
    """Write one config file, run the check on it, return its (location, message) findings."""
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body, encoding="utf-8")
    result = MECHANICAL_CHECKS["hook_handlers"](
        RunContext(), tmp_path, args, [ClassifiedFile(path=target, file_type="hooks")]
    )
    assert result.passed is not bool(result.occurrences)
    return list(result.occurrences or [])


def _lines(findings: list[tuple[str, str]]) -> list[int]:
    return [int(location.rsplit(":", 1)[1]) for location, _ in findings]


class TestEventRequirement:
    KNOWN: ClassVar[dict[str, Any]] = {"require": {"event": ["Stop", "PreToolUse"]}, "message": "unknown event"}


class TestPatternRequirement:
    HARDCODED: ClassVar[dict[str, Any]] = {
        "select": {"type": ["command"]},
        "require": {"not_matches": {"command": r'^"?/(?:home|Users|tmp|var|etc|opt)/'}},
        "message": "hardcoded path",
    }
    USES_VARIABLE: ClassVar[dict[str, Any]] = {
        "select": {"type": ["command"]},
        "require": {"matches": {"command": r"\$CLAUDE_PROJECT_DIR|\$\{CLAUDE_PROJECT_DIR\}"}},
        "any_handler": True,
        "message": "no project dir",
    }
