"""CLI subcommand: ails cache clear."""

from __future__ import annotations

import shutil
from pathlib import Path

import typer

from reporails_cli.interfaces.cli.helpers import console
from reporails_cli.interfaces.cli.typer_app import HELP_CONTEXT_SETTINGS

cache_app = typer.Typer(
    name="cache",
    help="Manage the maps ails keeps between runs.",
    context_settings=HELP_CONTEXT_SETTINGS,
)

_UNITS = ("B", "KB", "MB", "GB")


def _size(path: Path) -> int:
    """Bytes held by a file, or by every file under a folder."""
    if path.is_file():
        return path.stat().st_size
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file())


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

    map_cache = MapCache(cache_dir, run)
    maps = (
        map_cache.cache_path,
        map_cache.atoms_dir,
        FullMapCache(cache_dir).dir,
    )
    present = [path for path in maps if path.exists()]
    if not present:
        console.print("Nothing to clear: no maps are stored.")
        return

    freed = 0
    for path in present:
        freed += _size(path)
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
        console.print(f"Removed {path}")
    console.print(f"[green]Cleared the maps[/green]: {_human(freed)} freed. The next check maps from scratch.")
