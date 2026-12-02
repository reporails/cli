"""A file matched through a config scope carries that scope's `vcs`; a file with none gets it from where it sits."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path


from reporails_cli.core.platform.dto.classify import LinkEdge


def _edge(source: Path, target: Path, verb: str) -> LinkEdge:
    return LinkEdge(target=target, source=source, source_type="main", depth=1, verb=verb)


class _Ignores:
    """A `GitIgnored` that lists the files it is built with."""

    def __init__(self, *ignored: Path) -> None:
        self._ignored = frozenset(ignored)

    def __call__(self, root: Path, paths: Sequence[Path]) -> frozenset[Path]:
        return self._ignored & set(paths)
