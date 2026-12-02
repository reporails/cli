"""Edge-attribution coverage for `walk_markdown_links`.

One edge per `(source, target)`, depth tracking, verb (read/imported),
cycle termination, and `source_type` propagation from the seed map.
"""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.platform.dto.classify import LinkEdge


def _edges_to(edges: list[LinkEdge], target: Path) -> list[LinkEdge]:
    """Filter edges down to a specific target (paths are already resolved)."""
    resolved = target.resolve()
    return [e for e in edges if e.target == resolved]
