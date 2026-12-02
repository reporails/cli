"""The behave suite never starts or stops an api: it uses the one answering at `AILS_LOCAL_API_URL` and otherwise
skips the `@api` scenarios with a reason. A process the suite did not start is left running.

The "api" in these tests is a detached `sleep` standing in for a developer's own server; nothing listens on a port.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
from collections.abc import Iterator

import msgpack
import pytest

from reporails_cli.core.platform.adapters.payload import WIRE_SCHEMA_VERSION
from tests.behave import support

pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates]


@pytest.fixture
def detached() -> Iterator[list[int]]:
    """Detached `sleep` processes (reparented away from this test, like a server a developer started); every one still
    alive at the end is killed."""
    started: list[int] = []
    yield started
    for pid in started:
        with contextlib.suppress(OSError):
            os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))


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


@pytest.mark.skipif(os.name != "posix", reason="a detached stand-in process needs a POSIX shell")
def test_a_silent_api_skips_loudly_and_a_process_the_suite_did_not_start_stays_alive(
    detached: list[int], monkeypatch: pytest.MonkeyPatch
) -> None:
    by_hand = _detached_sleep(detached)  # the developer's own api, slow to answer or reloading
    launched: list[object] = []
    monkeypatch.setattr(support.subprocess, "run", lambda *args, **kwargs: launched.append(args))
    monkeypatch.setattr(support, "local_api_answers", lambda: False)

    reason = support.local_api_skip_reason()

    assert reason is not None
    assert support.LOCAL_API_URL in reason
    assert "NOT run" in reason
    assert launched == [], "the suite launched a process to get an api"
    assert support.process_alive(by_hand), "a process the suite did not start was stopped"


def test_an_answering_api_is_used_with_no_skip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(support, "local_api_answers", lambda: True)

    assert support.local_api_skip_reason() is None


def test_process_alive_tells_a_running_process_from_a_gone_one() -> None:
    assert support.process_alive(os.getpid())
    assert not support.process_alive(_dead_pid())


def test_a_diagnose_body_with_another_wire_version_fails_loudly() -> None:
    packed = msgpack.packb({"k": 1})

    assert support.decode_diagnose_body(bytes([WIRE_SCHEMA_VERSION]) + packed) == {"k": 1}
    with pytest.raises(AssertionError, match="wire version"):
        support.decode_diagnose_body(bytes([WIRE_SCHEMA_VERSION + 1]) + packed)
