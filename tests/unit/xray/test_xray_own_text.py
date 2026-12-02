"""The text each item of the coding agent's own context opens with is the text its size counts, read from a session
file the way the page's text route reads it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.xray import XrayCheck
from reporails_cli.core.platform.dto.xray_own import XrayOwnItem
from reporails_cli.core.xray.session import XraySession

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]

SESSION = "11111111-2222-3333-4444-555555555555"
TOOL = {
    "name": "Read",
    "description": "Reads a file",
    "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "limit": {"type": "integer"}}},
}


def _row(kind: str, second: int, **fields: object) -> dict[str, object]:
    stamp = f"2026-10-31T10:{second // 60:02d}:{second % 60:02d}.000Z"
    return {"type": kind, "timestamp": stamp, "sessionId": SESSION, "version": "2.1.309", "cwd": "/p", **fields}


def _attachment(second: int, **fields: object) -> dict[str, object]:
    return _row("attachment", second, attachment=fields)


def _reminder(text: str) -> str:
    return f"<system-reminder>\n{text}\n</system-reminder>"


def _blob(name: str, role: str, content: object) -> dict[str, object]:
    return {"type": "api-request-blob", "hash": name, "message": {"role": role, "content": content}}


def _session(
    tmp_path: Path, before: list[dict[str, object]], blobs: list[dict[str, object]], *, request: bool = True
) -> XraySession:
    """A main agent whose one reply answers a request made of `blobs`, after the `before` rows."""
    shape = {
        "type": "api-request-shape",
        "shapeHash": "shape",
        "shape": {"system": [{"type": "text", "text": "S" * 400}], "tools": [TOOL]},
    }
    asked = _row("api-request", 100, id="req", shapeHash="shape", keep=0, tail=[b["hash"] for b in blobs])
    usage = {"input_tokens": 2, "cache_creation_input_tokens": 100, "cache_read_input_tokens": 900, "output_tokens": 5}
    message = {"id": "msg", "role": "assistant", "model": "claude-sonnet-5-5", "content": [], "usage": usage}
    reply = _row("assistant", 101, message=message, requestRef="req")
    rows = [*before, shape, *blobs, *([asked] if request else []), reply]
    path = tmp_path / f"{SESSION}.jsonl"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    session = XraySession(tmp_path, path)
    session.refresh(RunContext().now())
    session.view(RunContext(), {}, XrayCheck("running", None), "newest")
    return session


def _item(session: XraySession, key: str) -> XrayOwnItem:
    own = session.view(RunContext(), {}, XrayCheck("running", None), "newest").nodes[0].detail.in_context.own  # type: ignore[union-attr]
    return next(item for item in own.rows if item.key == key)


def _chars(session: XraySession, key: str) -> int:
    return sum(len(text) for text in session.context_text("", key) or [])  # type: ignore[arg-type]
