"""Tests for funnel error parsing (policy.preflight) and CTA rendering (formatters.text.funnel_cta)."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.diagnostics import (
    FunnelError,
)
from reporails_cli.core.platform.dto.exclusion import FolderValue


@pytest.fixture
def no_key() -> bool:
    """The API-key answer of a keyless caller."""
    return False


@pytest.fixture
def held_key() -> bool:
    """The API-key answer of a caller holding an API key."""
    return True


class TestFunnelErrorResetPhrase:
    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_zero_reset_in_renders_empty(self) -> None:
        assert FunnelError(error="rate_limit_exceeded", reset_in=0).reset_phrase == ""

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_negative_reset_in_renders_empty(self) -> None:
        # Defensive — server clock skew or stale entry should never produce
        # "Try again in -5 min."
        assert FunnelError(error="rate_limit_exceeded", reset_in=-30).reset_phrase == ""

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_under_one_minute_rounds_up_to_one(self) -> None:
        # 30 seconds reads as "<1 min" — telling a user "0 min" is worse
        # than telling them "<1 min".
        assert FunnelError(error="rate_limit_exceeded", reset_in=30).reset_phrase == "Try again in <1 min. "

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_exact_minute_boundary(self) -> None:
        # 60 seconds → 1 minute, but rendered as "<1 min" (the rounding-up
        # rule kicks in only above 60s, so the prompt stays calibrated).
        assert FunnelError(error="rate_limit_exceeded", reset_in=60).reset_phrase == "Try again in <1 min. "

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_thirty_minutes(self) -> None:
        assert FunnelError(error="rate_limit_exceeded", reset_in=1800).reset_phrase == "Try again in ~30 min. "

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_rounds_up_partial_minute(self) -> None:
        # 61 s should not render as "~1 min" (which collides with <1 min).
        # Rounding up keeps the displayed wait honestly ≥ the real wait.
        assert FunnelError(error="rate_limit_exceeded", reset_in=61).reset_phrase == "Try again in ~2 min. "


def _dense_payload(spec: list[tuple[str, int]]) -> dict[str, object]:
    return {
        "files": [{"path": path} for path, _ in spec],
        "atoms": [{"fi": i} for i, (_, n) in enumerate(spec) for _ in range(n)],
    }


def _atoms_left(payload: dict[str, object], route: tuple[str, ...]) -> int:
    files = payload["files"]
    folders = [FolderValue((name,)) for name in route]
    left = 0
    for atom in payload["atoms"]:  # type: ignore[attr-defined]
        path = files[atom["fi"]]["path"]  # type: ignore[index]
        outside = path.startswith(("~/", "/"))
        if outside or not any(folder.holds(Path(path).as_posix()) for folder in folders):
            left += 1
    return left
