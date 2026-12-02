"""Sizing the API requests a transcript records: the rebuild of each request from shapes, blobs and rows."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

import pytest

from reporails_cli.core.eventbus.adapters.claude_requests import message_hash
from reporails_cli.core.eventbus.transcript import read_transcript
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonObject
from reporails_cli.core.platform.dto.events import EventRecord, RequestSize, TranscriptCursor

pytestmark = [pytest.mark.unit, pytest.mark.subsys_eventbus]

REAL = Path(os.environ.get("AILS_TEST_TRANSCRIPT", "/nonexistent/transcript.jsonl"))
STAMP = {"sessionId": "s1", "timestamp": "2026-11-03T10:00:00Z"}
USAGE = {"input_tokens": 1, "cache_creation_input_tokens": 2, "cache_read_input_tokens": 3}
SYSTEM_BLOB = {"role": "system", "content": [{"type": "text", "text": "note!"}]}
TOOL_RESULT_USER = {
    "role": "user",
    "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "abcd"}]}],
}
ASSISTANT_BLOCKS = [
    {"type": "thinking", "thinking": "", "signature": "sig12"},
    {"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": "/x"}, "caller": {"type": "direct"}},
]


def _blob(message: JsonObject) -> JsonObject:
    return {"type": "api-request-blob", "hash": message_hash(message["role"], message["content"]), "message": message}


_SYSTEM_DIGEST = hashlib.sha256(b"sys\n\ntem").hexdigest()


def _shape(shape_hash: str = "sh1") -> JsonObject:
    shape = {"system": [{"type": "text", "text": "sys"}, {"type": "text", "text": "tem"}], "tools": [{"name": "A"}]}
    return {"type": "api-request-shape", "shapeHash": shape_hash, "shape": shape}


def _user(content: object) -> JsonObject:
    return {"type": "user", "message": {"role": "user", "content": content}, **STAMP}


def _assistant(block: JsonObject, ref: str | None = None) -> JsonObject:
    row: JsonObject = {
        "type": "assistant",
        "message": {"id": "msg_1", "role": "assistant", "content": [block], "usage": USAGE},
        **STAMP,
    }
    if ref:
        row["requestRef"] = ref
    return row


def _request(request_id: str, keep: object, tail: object, shape_hash: object = "sh1") -> JsonObject:
    return {"type": "api-request", "id": request_id, "shapeHash": shape_hash, "keep": keep, "tail": tail, **STAMP}


def _merged(blocks: list[JsonObject], *, caller: bool) -> str:
    kept = blocks if caller else [{k: v for k, v in b.items() if k != "caller"} for b in blocks]
    return message_hash("assistant", kept)


def _fixture_rows() -> list[JsonObject]:
    string_user = "hello"
    string_hash = message_hash("user", string_user)
    tool_result_hash = message_hash("user", TOOL_RESULT_USER["content"])
    return [
        _shape(),
        _blob(SYSTEM_BLOB),
        _user(string_user),
        _assistant(ASSISTANT_BLOCKS[0], "req_1"),
        _assistant(ASSISTANT_BLOCKS[1], "req_1"),
        _request("req_1", 0, [message_hash("system", SYSTEM_BLOB["content"]), string_hash]),
        _user(TOOL_RESULT_USER["content"]),
        _request("req_2", 2, [_merged(ASSISTANT_BLOCKS, caller=False), tool_result_hash, "f" * 64]),
    ]


def _write(path: Path, rows: list[JsonObject]) -> None:
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _sizes(records: list[EventRecord]) -> list[RequestSize]:
    return [record.item for record in records if isinstance(record.item, RequestSize)]


def _read(path: Path) -> tuple[list[EventRecord], TranscriptCursor]:
    return read_transcript(RunContext().now(), "claude", path, TranscriptCursor())


def _blob_of(content: object, role: str = "user") -> JsonObject:
    return {"type": "api-request-blob", "hash": "h", "message": {"role": role, "content": content}}


def _png(width: int, height: int) -> str:
    header = (
        b"\x89PNG\r\n\x1a\n" + (13).to_bytes(4, "big") + b"IHDR" + width.to_bytes(4, "big") + height.to_bytes(4, "big")
    )
    return base64.b64encode(header + bytes(9)).decode()


def _image(data: str, media_type: str = "image/png", kind: str = "base64") -> JsonObject:
    return {"type": "image", "source": {"type": kind, "media_type": media_type, "data": data}}


@pytest.mark.skipif(not REAL.is_file(), reason="set AILS_TEST_TRANSCRIPT to a session transcript")
def test_real_transcript_rebuilds_with_few_unresolved() -> None:
    records, _ = _read(REAL)
    sizes = _sizes(records)
    assert sizes, "no api-request rows read"
    main = [r.item for r in records if isinstance(r.item, RequestSize) and r.subagent_id is None]
    assert sum(size.unresolved for size in main) <= 20
    # The subagent files rebuild too, with a few more tails whose messages the file never recorded.
    assert sum(size.unresolved for size in sizes) <= len(sizes) // 10
    ids = {size.request_id for size in sizes}
    refs = {r.usage.request_ref for r in records if r.usage and r.usage.request_ref and r.subagent_id is None}
    assert refs
    assert refs <= ids


_REMINDER = "<system-reminder>\nas you know\n</system-reminder>"
