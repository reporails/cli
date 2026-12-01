"""A behave run killed before its release leaves the local-api lock with a dead pid; the next run cleans it and stops
the api the killed run started."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.behave import support

pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates]


@pytest.fixture
def lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    state = tmp_path / "local-api.json"
    monkeypatch.setattr(support, "_API_STATE", state)
    monkeypatch.setattr(support, "LOCAL_API_URL", "http://localhost:8001")
    monkeypatch.setattr(support, "local_api_answers", lambda: True)
    monkeypatch.setattr(support, "api_repo", lambda: tmp_path)
    return state


def _dead_pid() -> int:
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()
    return child.pid


@pytest.mark.skipif(os.name != "posix", reason="the local api lock is POSIX only")
def test_dead_pid_is_dropped_and_the_next_release_stops_the_api(lock: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stopped: list[str] = []
    monkeypatch.setattr(support, "_poe", lambda api, task: stopped.append(task))
    dead = _dead_pid()
    lock.write_text(json.dumps({"started": True, "pids": [dead]}), encoding="utf-8")

    assert support.acquire_local_api()
    held = json.loads(lock.read_text(encoding="utf-8"))
    assert held == {"started": True, "pids": [os.getpid()]}

    support.release_local_api()
    assert stopped == ["api_stop"]
    assert json.loads(lock.read_text(encoding="utf-8")) == {"started": False, "pids": []}


@pytest.mark.skipif(os.name != "posix", reason="the local api lock is POSIX only")
def test_an_api_the_suite_did_not_start_is_never_stopped(lock: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stopped: list[str] = []
    monkeypatch.setattr(support, "_poe", lambda api, task: stopped.append(task))

    assert support.acquire_local_api()
    support.release_local_api()

    assert stopped == []
