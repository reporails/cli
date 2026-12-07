"""Remediation-workflow render — the remediation location index deserializes tolerantly and
reaches JSON.

The server withholds the `workflow` for the anon tier and pre-0.6.0 servers never emit
it, so the client must degrade to `None` on an absent/malformed key rather than error,
and the JSON envelope must carry it only when present.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import (
    LocationFinding,
    RemediationWorkflow,
    WorkflowLocation,
)
from reporails_cli.core.platform.dto.platform import CombinedResult, CombinedStats, ServerReply
from reporails_cli.formatters.json import format_combined_result

_ROOT = Path("/proj")


def _result(**overrides: object) -> CombinedResult:
    defaults: dict[str, object] = {
        "findings": (),
        "cross_file": (),
        "quality": None,
        "per_file_analysis": (),
        "stats": CombinedStats(),
        "offline": True,
        "hints": (),
        "cross_file_coordinates": (),
    }
    defaults.update(overrides)
    return CombinedResult(**defaults)  # type: ignore[arg-type]


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
@pytest.mark.module("src/reporails_cli/formatters/json.py")
def test_render_carries_a_move_s_expected_coordinates_relative() -> None:
    wf = RemediationWorkflow(
        locations=(
            WorkflowLocation(
                order=1,
                element="CLAUDE.md",
                kind="main",
                loading="session_start",
                files=("CLAUDE.md",),
                findings=(
                    LocationFinding(
                        rule="CORE:S:0056",
                        file="/proj/CLAUDE.md",
                        line=7,
                        pi=None,
                        op="move",
                        expect={"after": ["/proj/CLAUDE.md", 2, 1]},
                    ),
                ),
            ),
        ),
        summary="s",
    )
    data = format_combined_result(RunContext(), _result(reply=ServerReply(workflow=wf)), Path("/proj"))
    finding = data["workflow"]["locations"][0]["findings"][0]
    assert finding["op"] == "move" and finding["expect"] == {"after": ["CLAUDE.md", 2, 1]}
    assert "message" not in finding and "remedy" not in finding
