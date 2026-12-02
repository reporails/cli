"""The Hooks group lists every declared hook with whether it can fire, built from settings and transcript alone."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from reporails_cli.core.discovery.agent_discovery import claude_project_dir
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.xray import XrayView
from reporails_cli.core.platform.dto.xray_sources import HookDetail

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]


@pytest.fixture(autouse=True)
def _home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A home of its own, so no setting or session of the machine's user reaches the view."""
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    return home


def _declare(root: Path, *, silent_is_missing: bool = False) -> None:
    hooks = root / ".claude" / "hooks"
    hooks.mkdir()
    for name, mode in (("ran.sh", 0o755), ("silent.sh", 0o644)):
        if name == "silent.sh" and silent_is_missing:
            continue
        (hooks / name).write_text("#!/bin/sh\nexit 0\n")
        (hooks / name).chmod(mode)
    handlers = [
        {"type": "command", "command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/ran.sh'},
        {"type": "command", "command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/silent.sh'},
    ]
    settings = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": handlers}]}}
    (root / ".claude" / "settings.json").write_text(json.dumps(settings))


def _fire(
    session_file: Path,
    command: str | None,
    name: str = "PreToolUse:Bash",
    event: str = "PreToolUse",
    uuid: str = "h1",
) -> None:
    attachment = {
        "type": "hook_success",
        "hookName": name,
        "hookEvent": event,
        "exitCode": 0,
        "durationMs": 3,
        "stdout": "",
        "stderr": "",
        "content": "",
    }
    if command is not None:
        attachment["command"] = command
    row = {"type": "attachment", "timestamp": "2026-10-17T16:54:55.000Z", "sessionId": "s", "uuid": uuid}
    with session_file.open("a") as handle:
        handle.write(json.dumps({**row, "attachment": attachment}) + "\n")


def _hooks(view: XrayView) -> dict[str, HookDetail]:
    details = {source.name: source.detail for source in view.sources if source.kind == "hook"}
    return {name: detail for name, detail in details.items() if isinstance(detail, HookDetail)}


def _settings(root: Path, hooks: dict[str, list[dict[str, object]]]) -> None:
    script = root / ".claude" / "hooks" / "guard.sh"
    script.parent.mkdir(exist_ok=True)
    script.write_text("#!/bin/sh\nexit 0\n")
    script.chmod(0o755)
    (root / ".claude" / "settings.json").write_text(json.dumps({"hooks": hooks}))


def _never_fired(hooks: dict[str, HookDetail]) -> set[str]:
    """The declared guard hooks no firing ran."""
    return {name for name, detail in hooks.items() if name.endswith("\u00b7 guard.sh") and not detail.firing_count}


def _guard(matcher: str | None = None) -> dict[str, object]:
    handler = {"type": "command", "command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/guard.sh'}
    return {"hooks": [handler]} if matcher is None else {"matcher": matcher, "hooks": [handler]}


def _funnel(view: XrayView) -> tuple[int, int | None]:
    """The header's declared and fired counts, less the fixture session's own SessionStart and PreToolUse:Edit hooks,
    which no file declares and which count as an entry each."""
    row = next(row for row in view.verdict.funnel if row.kind == "hook")
    assert row.loaded is not None
    return row.on_disk - 2, row.loaded - 2


def _turn_off(path: Path, *, value: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.loads(path.read_text()) if path.is_file() else {}
    path.write_text(json.dumps({**data, "disableAllHooks": value}))


Spawned = list[Callable[[], None]]


def _earlier_session(root: Path, name: str, command: str, tool: str = "Bash") -> None:
    folder = claude_project_dir(RunContext().home().user_home, root)
    folder.mkdir(parents=True, exist_ok=True)
    _fire(folder / f"{name}.jsonl", command, f"PreToolUse:{tool}")
