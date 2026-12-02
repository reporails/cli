"""Mutation-killing tests for heal/mechanical_fixers.py.

Seam tests over the boundary conditions of each fixer: link-span overlap bounds,
line-index bounds, the constraint/kind guards, and the already-italic guard.
Also the dry-run write gate.
"""

from __future__ import annotations


from reporails_cli.core.mapper.annotate import check_specificity
from reporails_cli.core.platform.dto.ruleset import Atom


def _atom(
    line: int,
    text: str = "",
    *,
    charge_value: int = 0,
    position_index: int = 0,
    kind: str = "paragraph",
    unformatted_code: list[str] | None = None,
    file_path: str = "CLAUDE.md",
) -> Atom:
    return Atom(
        line=line,
        text=text,
        kind=kind,
        charge="CONSTRAINT" if charge_value < 0 else "DIRECTIVE" if charge_value > 0 else "NEUTRAL",
        charge_value=charge_value,
        modality="none",
        specificity="abstract",
        unformatted_code=unformatted_code or [],
        bold_tokens=check_specificity(text)[4],
        position_index=position_index,
        file_path=file_path,
    )


# ──────────────────────────────────────────────────────────────────
# wrap_site link-span bounds  (L55 <=, >=)
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# fix_unformatted_code line-index bounds  (L70 or, >=)
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# fix_bold_on_constraints  (L109 guard, L112 bounds, L128 change guard)
# ──────────────────────────────────────────────────────────────────


# ──────────────────────────────────────────────────────────────────
# fix_italic_constraints  (L157 heading guard, L160 bounds, L175 italic guard)
# ──────────────────────────────────────────────────────────────────
