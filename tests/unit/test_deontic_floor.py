"""A bare negative deontic heading imposes a one-way prohibition floor.

A list item under `## Don'ts` / `## Must Not` is forced to `CONSTRAINT` charge
regardless of the item's own sign (the heading
suppresses the behaviour, so a double-negation stays prohibited). Positive
headings (`## Do's` / `## Must`) carry NO floor (no mandate mirror). A
full-sentence heading (`## Never use mocks`) and a neutral topic heading
(`## Testing`) never match. The floor is charge-level — the item text is never
mutated — and applies at heading→list-item scope only.
"""

from __future__ import annotations


from reporails_cli.core.mapper.negative_headings import read_negative_headings
from reporails_cli.core.platform.dto.ruleset import Atom


def _item(charge: str, cv: int, heading: str, fmt: str = "list") -> Atom:
    """A list/prose atom under `heading`, carrying its own head-assigned charge."""
    atom = Atom(
        line=1,
        text="use the shared cache",
        kind="excitation",
        charge=charge,
        charge_value=cv,
        modality="imperative",
        specificity="abstract",
        format=fmt,
        heading_context=heading,
    )
    read_negative_headings([atom])
    return atom
