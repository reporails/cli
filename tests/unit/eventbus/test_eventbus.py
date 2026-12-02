"""The event bus core: real Claude Code payloads become records, nothing else is stored."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from reporails_cli.core.eventbus import dispatcher, port, store
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonObject
from reporails_cli.core.platform.dto.events import EventRecord, ToolUse

pytestmark = [pytest.mark.unit, pytest.mark.subsys_eventbus]

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "eventbus" / "claude_payloads.jsonl"
SESSION = "0eaf5219-a81f-478c-b211-a82b56ea93d9"
SUB = "abc6bd7ba7ca09f1e"
ROWS = FIXTURE.read_text().splitlines()

# (kind, tool_name, tool_use_id, paths, subagent_id, source) per fixture row, written out by hand.
EXPECTED = [
    ("session_start", None, None, (), None, "startup"),
    ("prompt_submit", None, None, (), None, None),
    ("pre_tool", "Read", "toolu_01Ajfwx36fLRkEBrR3KJgGL2", ("/work/proj/notes.md",), None, None),
    ("post_tool", "Read", "toolu_01Ajfwx36fLRkEBrR3KJgGL2", ("/work/proj/notes.md",), None, None),
    ("pre_tool", "Edit", "toolu_01TzEAKCWAsxLzF66Wy1Hbmf", ("/work/proj/notes.md",), None, None),
    ("post_tool", "Edit", "toolu_01TzEAKCWAsxLzF66Wy1Hbmf", ("/work/proj/notes.md",), None, None),
    ("pre_tool", "Write", "toolu_01XoTXN9Jdxsc7itwFNFSSL1", ("/work/proj/new.md",), None, None),
    ("post_tool", "Write", "toolu_01XoTXN9Jdxsc7itwFNFSSL1", ("/work/proj/new.md",), None, None),
    ("pre_tool", "Read", "toolu_01UKMHA2iscQyqzKaCyeBFdN", ("/work/proj/sub/x.txt",), SUB, None),
    ("post_tool", "Read", "toolu_01UKMHA2iscQyqzKaCyeBFdN", ("/work/proj/sub/x.txt",), SUB, None),
    ("stop", None, None, (), None, None),
    ("subagent_stop", None, None, (), SUB, None),
    ("pre_compact", None, None, (), None, "manual"),
    ("post_compact", None, None, (), None, "manual"),
    ("session_end", None, None, (), None, None),
]


def _folder() -> Path:
    return RunContext().home().xray_log_dir


def _record(agent: str, raw: bytes | str) -> None:
    run = RunContext()
    dispatcher.record_payload(
        run.home().xray_log_dir, agent, raw, now=run.now, cleanup_days=run.claude().claude_cleanup_period_days
    )


def _lines(session: str = SESSION) -> list[JsonObject]:
    return [json.loads(line) for line in store.events_path(_folder(), session).read_text().splitlines()]


def store_record() -> JsonObject:
    return EventRecord(agent="claude", event="stop", session_id=SESSION, time="t").to_json()


class _OtherAdapter:
    agent = "other"

    def resolve(self, payload: JsonObject, time: str) -> list[EventRecord]:
        return [
            EventRecord(agent="other", event="pre_tool", session_id=str(payload["sid"]), time="t", tool=ToolUse("X"))
        ]


@pytest.fixture
def subscribers() -> Iterator[list[port.EventSubscriber]]:
    saved = list(port.SUBSCRIBERS)
    yield port.SUBSCRIBERS
    port.SUBSCRIBERS[:] = saved


class _StartThenPromptAdapter:
    agent = "other"

    def resolve(self, payload: JsonObject, time: str) -> list[EventRecord]:
        return [
            EventRecord(agent="other", event=kind, session_id=SESSION, time=time)
            for kind in ("session_start", "prompt_submit")
        ]
