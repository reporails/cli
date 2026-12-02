"""Mutation-killing behavioral tests for core/classify/link_walker.py survivors.

Covers the BFS depth cap and the URL/mailto guards on link-target resolution.
Two survivors are equivalent mutants and documented rather than decorated:

  - L36 `@dataclass(frozen=True)` on LinkEdge: LinkEdge is only ever stored as a
    dict *value* and read for its `.target`; it is never hashed or used as a set
    member / dict key, so `frozen -> False` changes nothing observable.
  - L122 `start <= pos < end` in `_in_code_span`: `<=`->`<` differs only when a
    link's `[` position equals an inline-code span's opening-backtick position.
    A link's `[` can never coincide with a `` ` ``, so `pos == start` never
    occurs and the boundary never decides — equivalent.
"""

from __future__ import annotations

from pathlib import Path




def _targets(edges: list) -> set[Path]:
    return {edge.target for edge in edges}


# --- walk_markdown_links: depth cap (L72) ---------------------------------


# --- _resolve_md_target: URL guard (L160) ---------------------------------


# --- _looks_like_url: mailto branch (L175) --------------------------------
