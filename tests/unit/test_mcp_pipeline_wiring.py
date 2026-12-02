"""Unit-level wiring tests for the MCP tool shell's parity fixes (findings 3, 4, 5).

These pin the WIRING -- the right value reaches the right callee -- with everything else
mocked, so they run fast and need neither the bundled ONNX model nor the rules framework.
Project-level equivalence (the actual finding sets matching the CLI byte-for-byte) is
covered by `tests/integration/test_mcp_cli_equivalence.py`.
"""

from __future__ import annotations


import pytest


pytestmark = [pytest.mark.unit, pytest.mark.subsys_server]


# ---------------------------------------------------------------------------
# `scoped` must reach `run_m_probes` so a single-file validate
# skips project-aggregate mechanical checks, matching `ails check <file>`.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# A single-file `validate` target must root at the
# real project root (CLI parity), not `target.parent`.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# A server funnel rejection must reach the payload as a top-level
# `funnel` object. `offline` is never recomputed here: whether the rejection
# carries a real HTTP status or not, no diagnostics report was produced, which
# is the one condition that already decided `offline` upstream.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# The generic-scan fold must reach `_discover_files`: an
# `@`-import-reached file is added to the scored set and classified.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# `keep_target_locations` -- a targeted `validate` reply must narrow `files`
# and `cross_file` to the targeted paths too, not just `workflow.locations`.
# ---------------------------------------------------------------------------


def _target_payload(with_workflow: bool = True) -> dict:
    payload: dict = {
        "quality": 72.5,
        "level": "L2",
        "stats": {"total": 2},
        "surface_health": [{"name": "skills", "score": 4}],
        "files": {
            "skills/target/SKILL.md": {"findings": [{"rule": "CORE:S:0001"}], "count": 1},
            "skills/other/SKILL.md": {"findings": [{"rule": "CORE:S:0002"}], "count": 1},
        },
        "cross_file": [
            {"file_1": "skills/target/SKILL.md", "file_2": "CLAUDE.md", "line_1": 1, "line_2": 2, "type": "overlap"},
            {
                "file_1": "skills/other/SKILL.md",
                "file_2": "docs/other.md",
                "line_1": 3,
                "line_2": 4,
                "type": "overlap",
            },
        ],
        "cross_file_coordinates": [
            {"file_1": "skills/target/SKILL.md", "file_2": "CLAUDE.md", "type": "overlap", "count": 2},
            {"file_1": "skills/other/SKILL.md", "file_2": "docs/other.md", "type": "overlap", "count": 5},
        ],
        "pro": {"count": 7, "errors": 3, "warnings": 4},
    }
    if with_workflow:
        payload["workflow"] = {
            "summary": "s",
            "listed": [{"rule": "CORE:E:0004", "reason": "long", "count": 40}],
            "locations": [
                {"order": 1, "kind": "skills", "files": ["skills/target/SKILL.md"]},
                {"order": 2, "kind": "skills", "files": ["skills/other/SKILL.md"]},
            ],
        }
    return payload
