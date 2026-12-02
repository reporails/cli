"""The `ails hook` entry starts light and records without a network."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from reporails_cli.core.eventbus import store
from reporails_cli.core.eventbus.dispatcher import record_payload
from reporails_cli.core.eventbus.query import read_events
from reporails_cli.core.platform.config.run_context import RunContext

pytestmark = [pytest.mark.unit, pytest.mark.subsys_eventbus]

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "eventbus" / "claude_payloads.jsonl"
ROWS = FIXTURE.read_text().splitlines()
SESSION = json.loads(ROWS[0])["session_id"]
HEAVY = (
    "typer",
    "click",
    "onnxruntime",
    "numpy",
    "torch",
    "tokenizers",
    "pydantic",
    "reporails_cli.core.mapper",
)

TRACER = """
import io, json, sys
from reporails_cli.interfaces.cli import entry
sys.argv = ["ails", "hook", "--agent", "claude"]
sys.stdin = io.TextIOWrapper(io.BytesIO({payload!r}))
try:
    entry.run()
except SystemExit as exit_:
    code = exit_.code
print(json.dumps({{"code": code, "modules": sorted(sys.modules)}}))
"""


def test_recording_and_reading_need_no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise OSError("network blocked")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    run = RunContext()
    folder = run.home().xray_log_dir
    record_payload(folder, "claude", ROWS[0], now=run.now, cleanup_days=run.claude().claude_cleanup_period_days)
    records, nxt = read_events(folder, SESSION, 0)
    assert [r.event for r in records] == ["session_start"] and nxt == store.events_path(folder, SESSION).stat().st_size
