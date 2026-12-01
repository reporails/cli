"""CLI subcommand: ails daemon start|stop|status."""

from __future__ import annotations

from typing import TYPE_CHECKING

import typer

from reporails_cli.interfaces.cli.helpers import console
from reporails_cli.interfaces.cli.typer_app import HELP_CONTEXT_SETTINGS

if TYPE_CHECKING:
    from reporails_cli.core.platform.config.run_context import RunContext
    from reporails_cli.core.platform.dto.ports import DaemonTransport

daemon_app = typer.Typer(
    name="daemon",
    help="Manage the background analysis daemon.",
    context_settings=HELP_CONTEXT_SETTINGS,
)


def _running_daemon_stays(run: RunContext, transport: DaemonTransport) -> bool:
    """Whether a daemon already running leaves nothing to start; stops one left by an older version first."""
    from reporails_cli.core.mapper.daemon import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        is_daemon_running,
        retire_daemon,
    )
    from reporails_cli.core.mapper.daemon_client import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        ping,
        runs_newer_code,
        runs_older_code,
        serves_this_code,
    )

    daemon_dir = run.home().daemon_dir
    if not is_daemon_running(daemon_dir):
        return False
    pong = ping(transport, daemon_dir)
    if pong is None or serves_this_code(pong):
        console.print("[dim]Daemon already running.[/dim]")
        return True
    if not runs_older_code(pong):
        whose = "A newer version's" if runs_newer_code(pong) else "An unrecognized version's"
        console.print(f"[dim]{whose} daemon is running; this version checks without it.[/dim]")
        return True
    if not retire_daemon(transport, daemon_dir, pong.get("pid")):
        console.print("[yellow]A daemon from an older version of ails is busy; try again when it is idle.[/yellow]")
        raise typer.Exit(1)
    console.print("Stopped the daemon left by an older version of ails.")
    return False


@daemon_app.command()
def start() -> None:
    """Start the analysis daemon (keeps models loaded in background)."""
    from reporails_cli.core.mapper.daemon import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        is_daemon_running,
        start_daemon,
    )
    from reporails_cli.core.platform.adapters.daemon_socket import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        UnixDaemonSocket,
    )
    from reporails_cli.core.platform.adapters.http_get import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        http_get,
    )
    from reporails_cli.core.platform.config.run_context import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        RunContext,
    )
    from reporails_cli.interfaces.daemon_child import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        new_daemon_run,
    )

    run = RunContext()
    transport = UnixDaemonSocket()
    if _running_daemon_stays(run, transport):
        return

    console.print("Starting analysis daemon...")
    try:
        pid = start_daemon(transport, http_get, run.home().daemon_dir, new_daemon_run)
    except OSError as exc:
        console.print(f"[red]{exc}[/red]")
        console.print("[dim]Use 'ails check' directly — it falls back to in-process mapping.[/dim]")
        raise typer.Exit(1) from None
    if is_daemon_running(run.home().daemon_dir):
        console.print(f"[green]Daemon started[/green] (PID {pid})")
    else:
        console.print("[red]Failed to start daemon.[/red]")
        raise typer.Exit(1)


@daemon_app.command()
def stop() -> None:
    """Stop the analysis daemon."""
    from reporails_cli.core.mapper.daemon import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        stop_daemon,
    )
    from reporails_cli.core.platform.adapters.daemon_socket import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        UnixDaemonSocket,
    )
    from reporails_cli.core.platform.config.run_context import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        RunContext,
    )

    if stop_daemon(UnixDaemonSocket(), RunContext().home().daemon_dir):
        console.print("[green]Daemon stopped.[/green]")
    else:
        console.print("[dim]Daemon not running.[/dim]")


@daemon_app.command()
def status() -> None:
    """Show daemon status."""
    from reporails_cli.core.mapper.daemon import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        is_daemon_running,
    )
    from reporails_cli.core.mapper.daemon_client import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        ping,
        runs_newer_code,
        runs_older_code,
        serves_this_code,
    )
    from reporails_cli.core.platform.adapters.daemon_socket import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        UnixDaemonSocket,
    )
    from reporails_cli.core.platform.config.run_context import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        RunContext,
    )

    daemon_dir = RunContext().home().daemon_dir
    if not is_daemon_running(daemon_dir):
        console.print("Daemon: [dim]not running[/dim]")
        return

    resp = ping(UnixDaemonSocket(), daemon_dir)
    if not (resp and resp.get("ok")):
        console.print("Daemon: [yellow]PID file exists but unresponsive[/yellow]")
        return
    code = resp.get("code")
    details = [f"PID {resp.get('pid', '?')}"]
    if isinstance(code, str):
        details.append(f"version {code.rpartition('+map')[0] or code}")
    if runs_older_code(resp):
        details.append("left by an older version of ails; the next check replaces it")
    elif runs_newer_code(resp):
        details.append("a newer version's daemon; this version checks without it")
    elif not serves_this_code(resp):
        details.append("an unrecognized version's daemon; this version checks without it")
    console.print(f"Daemon: [green]running[/green] ({', '.join(details)})")
