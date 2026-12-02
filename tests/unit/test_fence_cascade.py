"""Fence-handling cascade in the atomizer.

A fence whose tag declares code, or whose untagged body parses as JSON / TOML /
Python, stays a single neutral `code_block` atom. A text or untagged fence whose
lines carry an instruction is read line-by-line so the instruction is scored; a
text fence with no instruction stays a neutral block.
"""

from __future__ import annotations




def _fence_atoms(atoms):
    return [a for a in atoms if a.format == "code_block"]


def _charges(atoms):
    return [a.charge for a in _fence_atoms(atoms)]


# ── emphasis-wrapped fenced prohibition is scored, not neutralized ─────────
# The gate and the emitted atom must classify a fenced line identically, off a
# markdown-STRIPPED plain form, so an emphasis-wrapped fenced prohibition (`**never** …`) scores
# CONSTRAINT on every bold/italic/backtick-wrapped fence.


# ── an explicit ```markdown / ```md tag is a demo surface, not a directive ─
