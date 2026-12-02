"""Which healed files the comparison names: a score that fell a display step, findings that came back."""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.dto.heal import HealedFile

pytestmark = [pytest.mark.unit, pytest.mark.subsys_heal]


def _healed(score: float | None, **rules: int) -> HealedFile:
    return HealedFile(score, rules, "2026-01-01T00:00:00+00:00")
