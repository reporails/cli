"""Mutation-killing tests for core.platform.policy.levels.

Each test reddens when a specific injected operator bug returns (verified by
scripts/mutation_probe.py). Covers the capability gates.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.dto.models import Level
from reporails_cli.core.platform.dto.results import DetectedFeatures
from reporails_cli.core.platform.policy.levels import (
    _level_has_capability,
)

pytestmark = pytest.mark.module("src/reporails_cli/core/platform/policy/levels.py")

# ── Governance / adaptive-memory OR detectors (L168, L170) ───────────


# ── Empty-capability level (L199) ────────────────────────────────────


class TestLevelHasCapability:
    @pytest.mark.subsys_platform
    @pytest.mark.unit
    @pytest.mark.subsys_gates
    def test_level_with_no_capabilities_passes_vacuously(self) -> None:
        # Kills L199 `return True -> False`: a level whose capability list is
        # empty (L0) passes vacuously.
        assert _level_has_capability(DetectedFeatures(), Level.L0) is True


# ── Detector dispatch (L206, L207) ───────────────────────────────────
