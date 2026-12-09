"""Whether a file's content checks ran, for a run and for each file the run named.

Pure decisions over values the entry point passes in.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from pathlib import Path

from reporails_cli.core.platform.dto.ruleset import RulesetMap, norm_file_key


def content_checks_ran(*, map_produced: bool, model_available: bool) -> bool:
    """Whether the run's content checks ran."""
    return map_produced and model_available


def files_without_content_checks(
    files: Iterable[Path],
    ruleset_map: RulesetMap | None,
    resolve: Callable[[Path], Path],
    *,
    model_available: bool,
) -> frozenset[Path]:
    """The `files` whose content checks did not run, as `resolve` spells them.

    All of them when the run's did not run; else those the map does not list (its file paths are absolute)."""
    resolved = [resolve(f) for f in files]
    if ruleset_map is None or not content_checks_ran(map_produced=True, model_available=model_available):
        return frozenset(resolved)
    listed = {resolve(Path(norm_file_key(record.path))) for record in ruleset_map.files}
    return frozenset(f for f in resolved if f not in listed)
