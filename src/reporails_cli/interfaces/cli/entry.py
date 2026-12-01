"""The `ails` console entry: starts light for `ails hook`, hands every other command to the Typer app."""

from __future__ import annotations

import sys
from datetime import UTC, datetime

HOOK_COMMAND = "hook"
DEFAULT_HOOK_AGENT = "claude"


def _hook_agent(args: list[str]) -> str:
    """The agent named by `--agent <name>` or `--agent=<name>` in `args`, else the default."""
    for index, arg in enumerate(args):
        if arg == "--agent" and index + 1 < len(args):
            return args[index + 1]
        if arg.startswith("--agent="):
            return arg.removeprefix("--agent=")
    return DEFAULT_HOOK_AGENT


HOOK_USAGE = "usage: ails hook [--agent NAME] < payload.json — records one agent hook payload from stdin"


def _run_hook(args: list[str]) -> None:
    """Record the payload on stdin as event records. Exits 0 on every path, prints nothing."""
    if sys.stdin.isatty():
        sys.stderr.write(HOOK_USAGE + "\n")
        sys.exit(0)
    try:
        # pylint: disable-next=import-outside-toplevel  # startup: the hook path must not load the CLI
        from reporails_cli.core.eventbus.dispatcher import record_payload

        # pylint: disable-next=import-outside-toplevel  # startup: the hook path must not load the CLI
        from reporails_cli.core.eventbus.port import subscribe

        # pylint: disable-next=import-outside-toplevel  # startup: the hook path must not load the CLI
        from reporails_cli.core.platform.config.bootstrap import env_flag, get_xray_log_dir

        # pylint: disable-next=import-outside-toplevel  # startup: the hook path must not load the CLI
        from reporails_cli.core.platform.config.claude_settings import claude_cleanup_period_days

        # pylint: disable-next=import-outside-toplevel  # startup: the hook path must not load the CLI
        from reporails_cli.core.platform.config.config import get_rules_path

        # pylint: disable-next=import-outside-toplevel  # startup: the hook path must not load the CLI
        from reporails_cli.core.platform.observability.log_levels import configure_logging

        # pylint: disable-next=import-outside-toplevel  # startup: the hook path must not load the CLI
        from reporails_cli.core.platform.observability.stage_timer import get_stage_timer, mark_event

        stage_timing = env_flag("AILS_STAGE_TIMING")
        configure_logging(stage_timing=stage_timing, stage_timing_only=True)
        agent = _hook_agent(args)
        subscribe(mark_event)
        with get_stage_timer().run(f"hook {agent}", enabled=stage_timing):
            record_payload(
                get_xray_log_dir(),
                agent,
                sys.stdin.buffer.read(),
                now=lambda: datetime.now(UTC),
                cleanup_days=lambda root: claude_cleanup_period_days(root, get_rules_path()),
            )
    except BaseException:  # pylint: disable=broad-exception-caught  # the hook must never fail or print into the agent's session
        pass
    sys.exit(0)


def run() -> None:
    """Console entry point of `ails` and `reporails-cli`."""
    if sys.argv[1:2] == [HOOK_COMMAND]:
        _run_hook(sys.argv[2:])
    from reporails_cli.interfaces.cli.main import (  # pylint: disable=import-outside-toplevel  # startup: the entry boundary that must start light
        main,
    )

    main()
