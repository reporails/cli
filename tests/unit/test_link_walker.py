"""Unit tests for `walk_markdown_links` reach-only behavior (targets derived from edge set)."""

from __future__ import annotations

from pathlib import Path



FIXTURE_ROOT = Path(__file__).resolve().parent.parent / "fixtures" / "generic-classification"


def _reached_targets(edges: list) -> set[Path]:
    """Collapse a `list[LinkEdge]` to the set of resolved target paths."""
    return {edge.target for edge in edges}
