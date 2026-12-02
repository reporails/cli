"""The behave suite stops only the local api process it launched itself: an api started by hand is never stopped, a
lock left by a killed run is cleared, and a start that times out is stopped on release and not tried again.

The "api" in these tests is a detached `sleep` standing in for the launched server; nothing listens on a port.
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.behave import support

pytestmark = [
    pytest.mark.unit,
    pytest.mark.subsys_gates,
    pytest.mark.skipif(os.name != "posix", reason="the local api lock is POSIX only"),
]


@pytest.fixture
def lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    state = tmp_path / "local-api.json"
    monkeypatch.setattr(support, "_API_STATE", state)
    monkeypatch.setattr(support, "_API_PID_FILE", tmp_path / "api.pid")
    monkeypatch.setattr(support, "LOCAL_API_URL", "http://localhost:8001")
    monkeypatch.setattr(support, "local_api_answers", lambda: True)
    monkeypatch.setattr(support, "api_repo", lambda: tmp_path)
    return state


@pytest.fixture
def detached() -> Iterator[list[int]]:
    """Start detached `sleep` processes (reparented away from this test, like the api the start task backgrounds);
    every one still alive at the end is killed."""
    started: list[int] = []
    yield started
    for pid in started:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)


def _detached_sleep(started: list[int]) -> int:
    out = subprocess.run(
        ["sh", "-c", "sleep 300 >/dev/null 2>&1 & echo $!"], capture_output=True, text=True, check=True
    ).stdout
    pid = int(out.strip())
    started.append(pid)
    return pid


def _dead_pid() -> int:
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()
    return child.pid


def _gone(pid: int, wait_s: float = 10) -> bool:
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        if not support._process_alive(pid):
            return True
        time.sleep(0.1)
    return False


def _write_lock(lock: Path, api: dict | None, users: list[int]) -> None:
    lock.write_text(json.dumps({"api": api, "pids": users, "failed": False}), encoding="utf-8")


def test_a_killed_runs_api_is_stopped_by_the_next_release(
    lock: Path, detached: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    tasks: list[str] = []
    monkeypatch.setattr(support, "_poe", lambda api, task: tasks.append(task))
    api = _detached_sleep(detached)
    _write_lock(lock, {"pid": api, "identity": support._process_identity(api)}, [_dead_pid()])

    assert support.acquire_local_api()
    support.release_local_api()

    assert _gone(api), "the api the killed run launched is still running"
    assert tasks == [], "release ran a port-wide api task"
    assert json.loads(lock.read_text(encoding="utf-8"))["api"] is None


@pytest.mark.parametrize("recorded", ["dead", "another process now"])
def test_a_stale_lock_is_cleared_and_a_hand_started_api_is_never_stopped(
    recorded: str, lock: Path, detached: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    tasks: list[str] = []
    monkeypatch.setattr(support, "_poe", lambda api, task: tasks.append(task))
    by_hand = _detached_sleep(detached)  # the api answering now, started by hand
    if recorded == "dead":
        record = {"pid": _dead_pid(), "identity": "Thu Jan  1 00:00:00 2026"}
    else:  # the recorded pid now belongs to a process started at another time
        record = {"pid": by_hand, "identity": "Thu Jan  1 00:00:00 2026"}
    _write_lock(lock, record, [_dead_pid()])

    assert support.acquire_local_api()
    support.release_local_api()

    assert support._process_alive(by_hand), "the hand-started api was stopped"
    assert tasks == [], "an api task ran against an api the suite did not launch"
    assert json.loads(lock.read_text(encoding="utf-8"))["api"] is None


def test_an_api_the_suite_did_not_start_is_never_stopped(lock: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tasks: list[str] = []
    monkeypatch.setattr(support, "_poe", lambda api, task: tasks.append(task))

    assert support.acquire_local_api()
    support.release_local_api()

    assert tasks == []


def _fake_start(detached: list[int], pid_file: Path, launched: list[int]):
    """An `api_start` stand-in: backgrounds a process and writes its pid file, as the api checkout's task does."""

    def poe(api: Path, task: str) -> None:
        assert task == "api_start", f"unexpected api task {task!r}"
        pid = _detached_sleep(detached)
        pid_file.write_text(f"{pid}\n", encoding="utf-8")
        launched.append(pid)

    return poe


def test_the_api_the_suite_launches_is_stopped_on_release(
    lock: Path, detached: list[int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launched: list[int] = []
    monkeypatch.setattr(support, "local_api_answers", lambda: bool(launched))
    monkeypatch.setattr(support, "_poe", _fake_start(detached, tmp_path / "api.pid", launched))

    assert support.acquire_local_api()
    assert len(launched) == 1
    support.release_local_api()

    assert _gone(launched[0]), "the api the suite launched is still running after release"


def test_a_start_that_times_out_is_not_retried_and_is_stopped_on_release(
    lock: Path, detached: list[int], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launched: list[int] = []
    monkeypatch.setattr(support, "local_api_answers", lambda: False)
    monkeypatch.setattr(support, "_API_START_WAIT_S", 0)
    monkeypatch.setattr(support, "_poe", _fake_start(detached, tmp_path / "api.pid", launched))

    assert not support.acquire_local_api()
    assert not support.acquire_local_api()
    assert len(launched) == 1, "a failed start was tried again"
    support.release_local_api()

    assert _gone(launched[0]), "the api launched by a start that timed out is still running"


def test_a_start_whose_server_exits_is_not_retried(lock: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    starts: list[str] = []

    def crashing_start(api: Path, task: str) -> None:
        starts.append(task)
        (tmp_path / "api.pid").write_text(f"{_dead_pid()}\n", encoding="utf-8")  # the server exited on start

    monkeypatch.setattr(support, "local_api_answers", lambda: False)
    monkeypatch.setattr(support, "_API_START_WAIT_S", 0)
    monkeypatch.setattr(support, "_poe", crashing_start)

    assert not support.acquire_local_api()
    assert not support.acquire_local_api()

    assert starts == ["api_start"], "a failed start was tried again"
