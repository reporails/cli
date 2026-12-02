"""The classifier's word sets are the only spelling of negation, hedge and absolute words."""

from __future__ import annotations

import pytest

from reporails_cli.core.heal.preservation.match import _leading_polarity_sign
from reporails_cli.core.mapper.classify import (
    AFFIRMATIVE_ABSOLUTES,
)


@pytest.mark.unit
@pytest.mark.subsys_heal
@pytest.mark.parametrize("opener", sorted(AFFIRMATIVE_ABSOLUTES))
def test_every_affirmative_absolute_opens_a_positive_polarity(opener: str) -> None:
    assert _leading_polarity_sign(f"{opener.capitalize()} run the tests") == 1


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_never_opens_a_negative_polarity() -> None:
    assert _leading_polarity_sign("Never run the tests") == -1
