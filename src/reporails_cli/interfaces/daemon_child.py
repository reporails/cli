"""The run factory the forked mapper daemon child serves with."""

from __future__ import annotations

from reporails_cli.core.platform.config.bootstrap import drop_run_offline
from reporails_cli.core.platform.config.run_context import RunContext


def new_daemon_run() -> RunContext:
    """Remove the run-scoped offline flag from this process and return a new run for the daemon."""
    drop_run_offline()
    return RunContext()
