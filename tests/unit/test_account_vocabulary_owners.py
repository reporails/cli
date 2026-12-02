"""The tier and auth-rejection vocabularies have one owner, and startup does not import the HTTP client."""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.dto import diagnostics


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_tier_labels_come_from_the_tier_sets() -> None:
    assert {"free", "pro", "team"} == diagnostics.ACCOUNT_TIERS
    assert [diagnostics.tier_label(t) for t in ("free", "pro", "team")] == ["Free", "Pro", "Team"]
    assert diagnostics.tier_label("anonymous") == diagnostics.tier_label("beta") == ""
