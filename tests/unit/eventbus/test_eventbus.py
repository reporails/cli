"""The event bus core: real Claude Code payloads become records, nothing else is stored."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from reporails_cli.core.eventbus import dispatcher, port, store
from reporails_cli.core.eventbus.query import read_events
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


@pytest.mark.parametrize(("row", "expected"), list(zip(ROWS, EXPECTED, strict=True)))
def test_each_row_resolves_correctly(row: str, expected: tuple[object, ...]) -> None:
    _record("claude", row)
    (record,), _ = read_events(_folder(), SESSION, 0)
    kind, tool, use_id, paths, sub, source = expected
    used = record.tool or ToolUse()
    got_paths = (used.path,) if used.path else ()
    assert (record.event, used.name, used.use_id, got_paths, record.subagent_id, record.source) == (
        kind,
        tool,
        use_id,
        paths,
        sub,
        source,
    )
    assert record.agent == "claude"
    assert record.session_id == SESSION
    assert record.cwd == "/work/proj"
    assert record.refusal is None


def store_record() -> JsonObject:
    return EventRecord(agent="claude", event="stop", session_id=SESSION, time="t").to_json()


@pytest.mark.parametrize(
    ("agent", "raw", "session", "reason"),
    [
        ("claude", json.dumps({"session_id": "s1", "hook_event_name": "Elicitation"}), "s1", "unknown event"),
        ("claude", json.dumps({"hook_event_name": "Stop"}), "unknown", "no session_id"),
        ("nosuch", ROWS[0], SESSION, "unknown agent: nosuch"),
        ("claude", b"\xff\x00 not json {", "unknown", "not JSON"),
        ("claude", "[1, 2]", "unknown", "unknown event"),
    ],
)
def test_refusals_are_recorded_never_raised(agent: str, raw: bytes | str, session: str, reason: str) -> None:
    _record(agent, raw)
    (record,), _ = read_events(_folder(), session, 0)
    assert record.event == "refusal" and record.agent == agent
    assert record.refusal is not None and reason in record.refusal
    assert record.tool is None


def test_an_unwritable_store_never_raises() -> None:
    folder = _folder()
    folder.parent.mkdir(parents=True, exist_ok=True)
    folder.write_text("a file where the folder should be")
    _record("claude", ROWS[0])
    _record("claude", b"garbage")
    assert folder.read_text() == "a file where the folder should be"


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


@pytest.mark.usefixtures("subscribers")
def test_a_subscriber_receives_the_records_the_store_wrote_in_order() -> None:
    seen: list[EventRecord] = []
    port.subscribe(seen.append)
    for row in ROWS[:4]:
        _record("claude", row)
    _record("nosuch", ROWS[0])
    stored, _ = read_events(_folder(), SESSION, 0)
    assert seen[:4] == stored[:4] and len(stored) == 5
    assert seen[4].event == "refusal" and seen == stored


class _StartThenPromptAdapter:
    agent = "other"

    def resolve(self, payload: JsonObject, time: str) -> list[EventRecord]:
        return [
            EventRecord(agent="other", event=kind, session_id=SESSION, time=time)
            for kind in ("session_start", "prompt_submit")
        ]


def test_a_malformed_remote_settings_cache_does_not_stop_the_records_of_a_payload_being_stored(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(port, "ADAPTERS", dict(port.ADAPTERS))
    port.register(_StartThenPromptAdapter())
    cache = Path.home() / ".claude" / "remote-settings.json"
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text("{not json")
    _record("other", "{}")
    assert [r.event for r in read_events(_folder(), SESSION, 0)[0]] == ["session_start", "prompt_submit"]
    assert sum("remote-settings.json" in m for m in caplog.messages) == 1
