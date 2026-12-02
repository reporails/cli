"""Transcript reading: usage per assistant response, turn ends, subagent runs and instruction loads."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from reporails_cli.core.eventbus.transcript import (
    read_transcript,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonObject, JsonValue, as_object
from reporails_cli.core.platform.dto.events import EventRecord, TranscriptCursor

pytestmark = [pytest.mark.unit, pytest.mark.subsys_eventbus]

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "eventbus" / "transcript"
VERSIONS = ["2.1.292", "2.1.301", "2.1.308"]
# The id of a response written as several rows, per version, and the counts the first one carries.
MULTI_ROW = {
    "2.1.292": ("msg_011Cg7bKBZpkQVnFBYzNB43E", (2, 23991, 13911)),
    "2.1.301": ("msg_011Cg8ACXPpjbPBiohByzaaQ", (2, 569, 25438)),
    "2.1.308": ("msg_011CgZ2f4i8X3Gk9apbYH945", None),
}
SUB_2_1_308 = "a27081343121455fb"


def _copy(version: str, tmp_path: Path) -> Path:
    shutil.copytree(FIXTURES / version, tmp_path / version)
    return tmp_path / version / "session.jsonl"


def _of(records: list[EventRecord], event: str) -> list[EventRecord]:
    return [record for record in records if record.event == event]


HARNESS = "2.1.308-harness"
BRIEF_SUB = "abrief0000000001"


def _text_size(*numbers: int) -> int:
    """The characters of the placeholder texts the harness fixture numbers."""
    return sum(len(f"PLACEHOLDER-TEXT-{number}") for number in numbers)


TURNS = "2.1.309-turns"
COMPACTION = "2.1.309-compaction"


def _edit_row(session: Path, match: Callable[[JsonObject], bool], edit: Callable[[JsonObject], None]) -> None:
    rows = [json.loads(line) for line in session.read_text().splitlines()]
    edit(next(row for row in rows if match(row)))
    session.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _boundary_kept(tmp_path: Path, preserved: JsonValue | None) -> tuple[list[EventRecord], list[str]]:
    """The compaction records of the compaction fixture whose boundary row carries `preserved` as its
    `preservedMessages` (the key is left out for None), and the refusal reasons."""
    session = _copy(COMPACTION, tmp_path)

    def edit(row: JsonObject) -> None:
        metadata = as_object(row["compactMetadata"])
        if preserved is not None:
            metadata["preservedMessages"] = preserved

    _edit_row(session, lambda r: r.get("subtype") == "compact_boundary", edit)
    records, _ = read_transcript(RunContext().now(), "claude", session, TranscriptCursor())
    return _of(records, "post_compact"), [r.refusal or "" for r in _of(records, "refusal")]


def _summary_line(link: str, text: str) -> str:
    row = {"type": "user", "isCompactSummary": True, "parentUuid": link, "message": {"role": "user", "content": text}}
    return json.dumps(row) + "\n"


def _tool_result(result: object) -> JsonObject:
    return {
        "type": "user",
        "uuid": "u1",
        "sessionId": "s",
        "timestamp": "2026-10-31T10:00:00.000Z",
        "message": {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "Launching skill"}],
        },
        "toolUseResult": result,
    }


def _deferred_row(**fields: JsonValue) -> JsonObject:
    return {
        "type": "attachment",
        "sessionId": "s",
        "timestamp": "2026-10-31T10:00:00.000Z",
        "attachment": {"type": "deferred_tools_delta", **fields},
    }


def _assistant_row(**message: object) -> JsonObject:
    usage = {"input_tokens": 1, "cache_creation_input_tokens": 2, "cache_read_input_tokens": 3}
    return {
        "type": "assistant",
        "sessionId": "s",
        "timestamp": "2026-10-31T10:00:00.000Z",
        "message": {"id": "msg_1", "usage": usage, **message},
    }


def _listing_row(**fields: object) -> JsonObject:
    attachment = {"type": "skill_listing", "content": "abc", "skillCount": 2, **fields}
    return {"type": "attachment", "sessionId": "s", "timestamp": "2026-10-31T10:00:00.000Z", "attachment": attachment}


HANDOFFS = "2.1.309-handoffs"
SUB_A, SUB_B, SUB_C, SUB_D, SUB_E = (
    "aaaa0000000000001",
    "abbb0000000000002",
    "accc0000000000003",
    "addd0000000000004",
    "aeee0000000000005",
)


def _handoff_records(tmp_path: Path) -> list[EventRecord]:
    records, _ = read_transcript(RunContext().now(), "claude", _copy(HANDOFFS, tmp_path), TranscriptCursor())
    return records


def _copy_session(tmp_path: Path) -> Path:
    return _copy(HANDOFFS, tmp_path) if not (tmp_path / HANDOFFS).exists() else tmp_path / HANDOFFS / "session.jsonl"


def _call_row(name: str, tool_input: object, use_id: str = "toolu_1") -> JsonObject:
    row = _assistant_row(content=[{"type": "tool_use", "id": use_id, "name": name, "input": tool_input}])
    return row


def _result_row(block: JsonObject) -> JsonObject:
    return {
        "type": "user",
        "sessionId": "s",
        "timestamp": "2026-10-31T10:00:00.000Z",
        "message": {"role": "user", "content": [{"type": "tool_result", **block}]},
    }


def _meta(**fields: object) -> JsonObject:
    return {"agentType": "general-purpose", **fields}  # type: ignore[dict-item]


def _text_row(*blocks: JsonObject) -> JsonObject:
    return _assistant_row(content=list(blocks))


def _reply_row(text: str, **message: object) -> JsonObject:
    return _assistant_row(content=[{"type": "text", "text": text}], **message)


def _first_row(content: object) -> JsonObject:
    return {"type": "user", "sessionId": "s", "timestamp": "2026-10-31T10:00:00.000Z", "message": {"content": content}}


def _shaped_subagent(tmp_path: Path, rows: list[dict[str, object]]) -> Path:
    session = tmp_path / "s1.jsonl"
    session.write_text("", encoding="utf-8")
    folder = tmp_path / "s1" / "subagents"
    folder.mkdir(parents=True)
    (folder / "agent-aaa.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return session


def _shape(shape_hash: str, system: list[str]) -> dict[str, object]:
    blocks = [{"type": "text", "text": text} for text in system]
    return {"type": "api-request-shape", "shapeHash": shape_hash, "shape": {"system": blocks, "tools": [{"name": "A"}]}}


def _walked(tmp_path: Path, notes: str, *, kept: bool) -> Path:
    """A subagent file whose second request keeps the first request's messages (or drops them); the first names a
    reminder blob, and an agent listing attachment was recorded before it."""
    reminder = {"role": "user", "content": notes}
    listing = {
        "type": "attachment",
        "sessionId": "s1",
        "timestamp": "2026-11-01T10:00:00.000Z",
        "attachment": {"type": "agent_listing_delta", "addedTypes": ["h"], "addedLines": ["- h: x"]},
    }
    blob = {"type": "api-request-blob", "hash": "n", "message": reminder}
    stamp = {"sessionId": "s1", "timestamp": "2026-11-01T10:00:01.000Z"}
    first = {"type": "api-request", "id": "r1", "shapeHash": "one", "keep": 0, "tail": ["n"], **stamp}
    second = {"type": "api-request", "id": "r2", "shapeHash": "one", "keep": 1 if kept else 0, "tail": [], **stamp}
    return _shaped_subagent(tmp_path, [_shape("one", ["SYS"]), listing, blob, first, second])


def _user_row(content: JsonValue, **extra: JsonValue) -> str:
    return json.dumps({"type": "user", "message": {"content": content}, **extra}) + "\n"


def _attachment_session(tmp_path: Path, *attachments: JsonObject, boundary: JsonObject | None = None) -> Path:
    stamp = {"sessionId": "s1", "timestamp": "2026-11-03T10:00:00Z", "cwd": "/p"}
    rows: list[JsonObject] = [{"type": "system", "subtype": "compact_boundary", **(boundary or {}), **stamp}]
    rows += [{"type": "attachment", "attachment": item, **stamp} for item in attachments]
    path = tmp_path / "session.jsonl"
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    return path


def _recall_row(memories: JsonValue) -> JsonObject:
    row = _deferred_row()
    row["attachment"] = {"type": "relevant_memories", **({} if memories is None else {"memories": memories})}
    return row


WORKFLOW = "2.1.311-workflow"
WF_RUN = "wf_test01"
WF_A, WF_B = "awf0000000000001", "awf0000000000002"
WF_AGENTS = [(WF_A, 0, "Build", "PLACEHOLDER-LABEL-1"), (WF_B, 1, "Verify", "PLACEHOLDER-LABEL-2")]


def _workflow_session(tmp_path: Path) -> Path:
    shutil.copytree(FIXTURES / WORKFLOW, tmp_path / WORKFLOW)
    return tmp_path / WORKFLOW / "session.jsonl"


WF_HANDBACK_1 = json.dumps({"status": "built", "note": "PLACEHOLDER-WF-HANDBACK-1"}, indent=2, ensure_ascii=False)
WF_HANDBACK_2 = "PLACEHOLDER-WF-HANDBACK-2"
