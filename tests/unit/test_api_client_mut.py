"""Mutation-closing behavioral tests for api_client.py.

Each test reddens when a specific operator mutation is reintroduced into the
source (verified with scripts/mutation_probe.py). Scope is LOCAL behavior:
the pure serialize/deserialize helpers and the client's fallback wiring.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.adapters.api_client import (
    _deserialize_cross_file,
)

pytestmark = [
    pytest.mark.usefixtures("server_reachable"),
    pytest.mark.module("src/reporails_cli/core/platform/adapters/api_client.py"),
]

# --- L517: per_file diagnostic required-field guard (or -> and, 3 sites) ---


def _per_file_payload(diag: dict) -> dict:
    return {"per_file": [{"file": "a.md", "diagnostics": [diag]}]}


_COMPLETE_DIAG = {"line": 5, "severity": "error", "rule": "R1", "message": "boom"}


# --- L554: cross_file required-field guard (`is None` -> `is not None`) ---


_COMPLETE_CF = {
    "file_1": "a.md",
    "file_2": "b.md",
    "line_1": 1,
    "line_2": 2,
    "finding_type": "conflict",
}


@pytest.mark.subsys_gates
@pytest.mark.subsys_platform
@pytest.mark.unit
@pytest.mark.subsys_api
def test_complete_cross_file_entry_is_kept():
    """A complete cross_file entry must be retained.

    With `is None` flipped to `is not None`, a complete entry (no None values)
    is skipped, dropping it — asserting it is kept reddens the mutant.
    """
    result = _deserialize_cross_file({"cross_file": [dict(_COMPLETE_CF)]})
    assert len(result) == 1
    assert result[0].file_1 == "a.md"


# --- lint() forwards the local entries unchanged ---


def _make_map():
    from reporails_cli.core.platform.dto.ruleset import RulesetMap, RulesetSummary

    return RulesetMap(
        schema_version="1.0.0",
        embedding_model="test",
        generated_at="2026-01-01T00:00:00Z",
        files=(),
        atoms=(),
        summary=RulesetSummary(n_atoms=0, n_charged=0, n_neutral=0),
    )
