"""A mapper daemon a test started and never stopped exits on its own, so a killed test run leaves none behind.

A killed pytest process skips its teardown. The daemon it forked runs in its own session, so it
outlives the run and holds its model memory until its idle bound passes. The suite env bounds that
idle time short.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from reporails_cli.core.mapper.daemon import daemon_pid
from reporails_cli.core.platform.config.run_context import RunContext
from tests.behave.support import process_alive
from tests.suite_env import SUITE_DEFAULTS

# Seconds past the idle bound the daemon is given to notice it and exit (its accept loop polls each second).
_GRACE_S = 20.0
# Longest this test waits for the exit, so a suite env without a short bound fails in minutes, not half an hour.
_MAX_WAIT_S = 90


@pytest.mark.integration
@pytest.mark.slow
@pytest.mark.requires_model
@pytest.mark.subsys_runtime
@pytest.mark.subsys_map
def test_unstopped_daemon_exits_within_the_suite_idle_bound() -> None:
    """A daemon started the way a test starts one, left running, is gone once the suite idle bound passes."""
    assert "AILS_DAEMON_IDLE_S" in SUITE_DEFAULTS, (
        "tests/suite_env.py SUITE_DEFAULTS sets no AILS_DAEMON_IDLE_S: a daemon a test leaves running keeps the "
        "product idle bound and outlives a killed run"
    )
    bound = min(int(SUITE_DEFAULTS["AILS_DAEMON_IDLE_S"]), _MAX_WAIT_S)
    ails = Path(sys.executable).parent / "ails"
    started = subprocess.run(
        [str(ails), "daemon", "start"], env=os.environ.copy(), capture_output=True, text=True, timeout=120, check=False
    )
    assert started.returncode == 0, started.stdout + started.stderr
    pid = daemon_pid(RunContext().home().daemon_dir)
    assert pid is not None
    assert process_alive(pid)

    deadline = time.monotonic() + bound + _GRACE_S
    while process_alive(pid) and time.monotonic() < deadline:
        time.sleep(1.0)

    assert not process_alive(pid), f"daemon {pid} still running {bound + _GRACE_S:.0f}s after start"
