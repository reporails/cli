"""The step a forked mapper daemon child takes before it serves."""

from __future__ import annotations

from reporails_cli.core.platform.config.bootstrap import drop_run_offline
from reporails_cli.core.platform.config.run_context import RunContext


def prepare_child() -> RunContext:
    """Remove the run-scoped offline flag from this process and return the run the daemon serves with."""
    drop_run_offline()
    return RunContext()
