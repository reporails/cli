"""Which headings count as category labels: a leading word that is no order, and no instruction after it."""

from __future__ import annotations


from reporails_cli.core.platform.dto.ruleset import Atom


def _heading(text: str) -> Atom:
    return Atom(
        line=1,
        text=text,
        kind="heading",
        charge="NEUTRAL",
        charge_value=0,
        modality="none",
        specificity="abstract",
        format="heading",
        depth=2,
    )
