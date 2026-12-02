"""Mutation-killing tests for mapper/markdown_extract.py.

Seam tests over the pure structure helpers: prose-line detection, config-block
boundary detection, trailing-config-tail blanking, body-YAML blanking, repo-dump
scaffolding removal, frontmatter offset, softbreak splitting, inline-code
extraction, and block-stack → format mapping. Each asserts the extracted result,
so a mutated operator produces the wrong structure and reddens the test.
"""

from __future__ import annotations




class _Child:
    """Minimal markdown-it inline child stand-in (has .type and .content)."""

    def __init__(self, type_: str, content: str = "") -> None:
        self.type = type_
        self.content = content


# ──────────────────────────────────────────────────────────────────
# _config_block_end  (L96, L98, L100, L103, L106, L145 via _blank_body_yaml_blocks)
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# _blank_trailing_config_tail  (L119 saw_key init, L120 or→and, L122 saw_key set)
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# _blank_repo_dump_headers  (L170/L171 and→or, L172 or→and)
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# _strip_frontmatter offset  (L207 !=→==)
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# _split_at_softbreaks  (L222 ==→!=)
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# _extract_texts inline code  (L264 ==→!=)
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# _determine_format  (L287/289/291/293 ==→!=)
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# A body ``---`` block whose content is headings +
# bullets under a prose-shaped label line (`Usage:`, `Trigger:`) must NOT be
# read as a YAML block and blanked — every non-blank line must be YAML-shaped
# for the block to qualify.
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# `_blank_body_yaml_blocks` must never blank content
# inside a fenced code block — a ``---``-delimited YAML sample inside a
# ```yaml fence is real content, not body frontmatter.
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# `_strip_frontmatter`'s leading strip needs a YAML
# guard (a `#` heading right after the opener is NOT frontmatter) and must
# match the closer as a whole ``---`` line, not any substring prefix (`----`).
# ──────────────────────────────────────────────────────────────────
