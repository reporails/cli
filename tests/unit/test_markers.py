"""`core/mapper/markers.py` — projecting a parent line's formatting back onto its spans."""

from __future__ import annotations

from typing import Any

import pytest

from reporails_cli.core.mapper import md_parser
from reporails_cli.core.mapper.markers import project_markers, strip_markdown_inline


# ── red-first regressions ────────────────────


# ── triple-star bold+italic must both project ───────


def _inline_parses_for_nest(depth: int, monkeypatch: pytest.MonkeyPatch) -> tuple[int, list[tuple[int, int, str]]]:
    """How many inline parses projecting a `depth`-deep nest of italic runs takes, and the projection."""
    md = "Never " + "*a " * depth + "b" + " a*" * depth
    plain = strip_markdown_inline(md)
    md_parser._inline_spans.cache_clear()
    parses = 0
    real = md_parser.md_parser.parseInline

    def counting(*args: Any, **kwargs: Any) -> Any:
        nonlocal parses
        parses += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(md_parser.md_parser, "parseInline", counting)
    markers = project_markers(md, plain)
    monkeypatch.undo()
    return parses, markers
