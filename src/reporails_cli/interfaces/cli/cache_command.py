"""CLI subcommand: ails cache clear."""

from __future__ import annotations

import typer

from reporails_cli.interfaces.cli.helpers import console
from reporails_cli.interfaces.cli.typer_app import HELP_CONTEXT_SETTINGS

cache_app = typer.Typer(
    name="cache",
    help="Manage the maps ails keeps between runs.",
    context_settings=HELP_CONTEXT_SETTINGS,
)

_UNITS = ("B", "KB", "MB", "GB")


def _human(size: float) -> str:
    """A byte count as a short size, e.g. ``885.0 MB``."""
    for unit in _UNITS[:-1]:
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} {_UNITS[-1]}"


@cache_app.command("clear")
def clear() -> None:
    """Stop the analysis daemon and remove the maps ails produced; models stay."""
    from reporails_cli.core.mapper.daemon import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        daemon_pid,
        is_daemon_running,
        retire_daemon,
    )
    from reporails_cli.core.mapper.full_map_cache import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        FullMapCache,
    )
    from reporails_cli.core.mapper.map_cache import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        MapCache,
    )
    from reporails_cli.core.platform.adapters.daemon_socket import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        UnixDaemonSocket,
    )
    from reporails_cli.core.platform.config.run_context import (  # pylint: disable=import-outside-toplevel  # startup: loads when the command runs
        RunContext,
    )

    run = RunContext()
    cache_dir = run.home().cache_dir
    daemon_dir = run.home().daemon_dir
    if is_daemon_running(daemon_dir):
        if not retire_daemon(UnixDaemonSocket(), daemon_dir, daemon_pid(daemon_dir)):
            console.print(
                "[red]The analysis daemon is still running[/red] (a check may be using it): nothing was removed. "
                "Run `ails cache clear` again once it has finished."
            )
            raise typer.Exit(1)
        console.print("Stopped the analysis daemon.")

    removals = [*MapCache(cache_dir, run).clear(), *FullMapCache(cache_dir).clear()]
    if not removals:
        console.print("Nothing to clear: no maps are stored.")
        return

    for removal in removals:
        if not removal.left:
            console.print(f"Removed {removal.path}", markup=False, soft_wrap=True)
    left = [message for removal in removals for message in removal.left]
    for message in left:
        console.print(message, markup=False, soft_wrap=True)
    freed = _human(sum(removal.freed for removal in removals))
    if left:
        console.print(f"[red]Some maps were left[/red]: {len(left)} could not be removed; {freed} freed.")
        raise typer.Exit(1)
    console.print(f"[green]Cleared the maps[/green]: {freed} freed. The next check maps from scratch.")
