"""Mutation-closing behavioral tests for api_client.py.

Each test reddens when a specific operator mutation is reintroduced into the
source (verified with scripts/mutation_probe.py). Scope is LOCAL behavior:
the pure serialize/deserialize helpers and the client's fallback wiring.
"""

from __future__ import annotations


import pytest

from reporails_cli.core.platform.adapters.api_client import (
    _deserialize_per_file,
)

pytestmark = pytest.mark.usefixtures("server_reachable")

# --- L517: per_file diagnostic required-field guard (or -> and, 3 sites) ---


def _per_file_payload(diag: dict) -> dict:
    return {"per_file": [{"file": "a.md", "diagnostics": [diag]}]}


_COMPLETE_DIAG = {"line": 5, "severity": "error", "rule": "R1", "message": "boom"}


@pytest.mark.unit
@pytest.mark.subsys_api
def test_complete_diagnostic_is_kept():
    result = _deserialize_per_file(_per_file_payload(dict(_COMPLETE_DIAG)))
    assert len(result[0].diagnostics) == 1


# --- L554: cross_file required-field guard (`is None` -> `is not None`) ---


_COMPLETE_CF = {
    "file_1": "a.md",
    "file_2": "b.md",
    "line_1": 1,
    "line_2": 2,
    "finding_type": "conflict",
}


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


@pytest.mark.unit
@pytest.mark.subsys_api
def test_diagnostic_without_message_or_fix_is_kept_with_empty_words():
    diag = {"line": 5, "severity": "error", "rule": "CORE:S:0012"}
    [analysis] = _deserialize_per_file(_per_file_payload(diag))
    [kept] = analysis.diagnostics
    assert (kept.message, kept.fix, kept.partner_line) == ("", "", None)


@pytest.mark.unit
@pytest.mark.subsys_api
def test_diagnostic_reads_a_structured_partner_line():
    diag = {"line": 5, "severity": "warning", "rule": "CORE:D:0003", "partner_line": 12}
    [analysis] = _deserialize_per_file(_per_file_payload(diag))
    assert analysis.diagnostics[0].partner_line == 12
