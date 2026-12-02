"""Which headings count as category labels: a leading word that is no order, and no instruction after it."""

from __future__ import annotations

import pytest

from reporails_cli.core.mapper.heading_labels import is_label_heading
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


@pytest.mark.unit
@pytest.mark.subsys_map
def test_a_non_heading_atom_is_no_label() -> None:
    atom = _heading("Keep — notes")
    atom.kind = "prose"
    assert is_label_heading(atom) is False
