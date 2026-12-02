"""Mutation-killing tests for mapper/serialize.py.

Two seams:
  1. Atom JSON round-trip — style dispatch, ambiguous flag, optional-field
     default coercions must survive serialize→deserialize.
  2. validate_atoms — the schema/consistency invariant tuples and the
     distribution ratio must flag exactly the violating atoms and nothing else.
"""

from __future__ import annotations



from reporails_cli.core.mapper.serialize import (
    validate_atoms,
)
from reporails_cli.core.platform.dto.ruleset import Atom


def _atom(
    *,
    charge_value: int = 0,
    charge: str = "NEUTRAL",
    modality: str = "none",
    kind: str = "excitation",
    text: str = "some plain content",
    line: int = 1,
    **kw,
) -> Atom:
    return Atom(
        line=line,
        text=text,
        kind=kind,
        charge=charge,
        charge_value=charge_value,
        modality=modality,
        specificity="abstract",
        **kw,
    )


# ──────────────────────────────────────────────────────────────────
# Round-trip: style dispatch + ambiguous flag  (L57, L150-156, L182)
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# slots (span coordinates) + stage/over_merged/etc.
# round-trip through the JSON serializer (daemon dict path + full-map cache).
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# save_ruleset_map parent mkdir  (L213 parents/exist_ok)
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# validate_atoms schema/consistency tuples  (L331-334, L357, L370)
# ──────────────────────────────────────────────────────────────────


def _consistency_msgs(atom: Atom) -> list[str]:
    return [f.message for f in validate_atoms([atom]) if f.rule == "consistency"]


def _rules_for(atom: Atom) -> set[str]:
    return {f.rule for f in validate_atoms([atom])}


# ──────────────────────────────────────────────────────────────────
# distribution ratio  (L387 n_charged count, L392 low-ratio guard)
# ──────────────────────────────────────────────────────────────────
