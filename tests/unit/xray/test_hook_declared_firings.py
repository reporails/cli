"""Which declared hooks a recorded firing marks as fired: every handler of the event whose matcher selects the tool."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.events import EventRecord, HookFiring
from reporails_cli.core.platform.dto.xray_build import Frame
from reporails_cli.core.platform.dto.xray_sources import HookDetail
from reporails_cli.core.xray.graph.hook_sources import hook_sources

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]

TIME = "2026-11-24T15:00:00.000Z"


def _declare(root: Path, hooks: dict[str, list[dict[str, object]]]) -> Frame:
    settings = root / ".claude" / "settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text(json.dumps({"hooks": hooks}))
    return Frame(
        0.0,
        RunContext().home().anchors(root),
        {},
        {},
        {},
        False,
        RunContext().expand_user,
        settings_files=(settings,),
    )


def _group(matcher: str | None, *commands: str) -> dict[str, object]:
    group: dict[str, object] = {"hooks": [{"type": "command", "command": command} for command in commands]}
    if matcher is not None:
        group["matcher"] = matcher
    return group


def _firing(label: str, event: str, command: str | None) -> HookFiring:
    return HookFiring(label, event, None, command, None, None, "ran", 0)


def _record(firing: HookFiring) -> EventRecord:
    return EventRecord("claude", "hook_firing", "s", TIME, item=firing)


def _unfired(records: list[EventRecord], frame: Frame) -> list[str]:
    entries = hook_sources(RunContext().claude().hooks_switch(frame.anchors.root), records, [], frame)
    return [e.name for e in entries if isinstance(e.detail, HookDetail) and not e.detail.firing_count]
