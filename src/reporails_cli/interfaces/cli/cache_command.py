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
        stop_daemon,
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
    if stop_daemon(UnixDaemonSocket(), run):
        console.print("Stopped the analysis daemon.")

    removed = MapCache(cache_dir, run).clear() + FullMapCache(cache_dir).clear()
    if not removed:
        console.print("Nothing to clear: no maps are stored.")
        return

    for path, _ in removed:
        console.print(f"Removed {path}", markup=False, soft_wrap=True)
    freed = sum(size for _, size in removed)
    console.print(f"[green]Cleared the maps[/green]: {_human(freed)} freed. The next check maps from scratch.")
