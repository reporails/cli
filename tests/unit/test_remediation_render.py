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
    ListedFinding,
    LocationFinding,
    LocationRelation,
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
def test_render_workflow_present_in_json() -> None:
    wf = RemediationWorkflow(
        locations=(
            WorkflowLocation(
                order=1,
                element="CLAUDE.md",
                kind="main",
                loading="session_start",
                files=("CLAUDE.md",),
                importance="gate_mover",
                findings=(LocationFinding(rule="CORE:C:0042", file="CLAUDE.md", line=5, pi=1, op="direct"),),
            ),
        ),
        summary="sum",
    )
    data = format_combined_result(RunContext(), _result(reply=ServerReply(workflow=wf)), _ROOT)
    loc = data["workflow"]["locations"][0]
    assert data["workflow"]["summary"] == "sum"
    assert loc["order"] == 1 and "tier" not in loc and loc["kind"] == "main"
    assert loc["files"] == ["CLAUDE.md"]
    assert loc["findings"] == [
        {
            "rule": "CORE:C:0042",
            "file": "CLAUDE.md",
            "line": 5,
            "pi": 1,
            "op": "direct",
            "expect": {},
            "impact_tier": "",
            "members": [],
        }
    ]
    assert loc["relations"] == []


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
def test_render_normalizes_absolute_location_paths() -> None:
    # The server builds paths in the map's absolute coordinates; the JSON must show them
    # project-relative, consistent with the per-finding locations (and no home leak).
    wf = RemediationWorkflow(
        locations=(
            WorkflowLocation(
                order=1,
                element="/home/u/proj/.claude/rules/style.md",
                kind="rule",
                loading="on_demand",
                files=("/home/u/proj/.claude/rules/style.md",),
                findings=(
                    LocationFinding(
                        rule="CORE:D:0002",
                        file="/home/u/proj/.claude/rules/style.md",
                        line=5,
                        pi=None,
                    ),
                ),
            ),
        ),
        summary="s",
    )
    loc = format_combined_result(RunContext(), _result(reply=ServerReply(workflow=wf)), Path("/home/u/proj"))[
        "workflow"
    ]["locations"][0]
    assert loc["element"] == ".claude/rules/style.md"
    assert loc["files"] == [".claude/rules/style.md"]
    assert loc["findings"][0]["file"] == ".claude/rules/style.md"
    assert loc["findings"][0]["pi"] is None


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
def test_render_carries_finding_impact_tier() -> None:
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
                        rule="CORE:C:0042",
                        file="CLAUDE.md",
                        line=5,
                        pi=1,
                        op="direct",
                        impact_tier="gate_mover",
                    ),
                ),
            ),
        ),
        summary="s",
    )
    data = format_combined_result(RunContext(), _result(reply=ServerReply(workflow=wf)), _ROOT)
    assert data["workflow"]["locations"][0]["findings"][0]["impact_tier"] == "gate_mover"


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
def test_render_carries_listed_reason_code() -> None:
    wf = RemediationWorkflow(
        listed=(ListedFinding(rule="CORE:S:0039", reason="cosmetic", count=2),),
        summary="s",
    )
    data = format_combined_result(RunContext(), _result(reply=ServerReply(workflow=wf)), _ROOT)
    assert data["workflow"]["listed"] == [{"rule": "CORE:S:0039", "reason": "cosmetic", "count": 2}]


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
def test_render_workflow_omitted_when_absent() -> None:
    data = format_combined_result(RunContext(), _result(reply=ServerReply(workflow=None)), _ROOT)
    assert "workflow" not in data


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
def test_render_empty_workflow_still_renders() -> None:
    """A clean paid project (no locations, nothing listed) is a real workflow result —
    "nothing to rewrite" — not the absence of the paid feature. Before the fix this read
    exactly like the anon/offline case (no `workflow` key at all), so a paid clean project's
    own client read "no workflow" and told the user heal needs a paid account."""
    data = format_combined_result(
        RunContext(),
        _result(reply=ServerReply(workflow=RemediationWorkflow(locations=(), listed=(), summary="none"))),
        _ROOT,
    )
    assert data["workflow"]["locations"] == []
    assert data["workflow"]["summary"] == "none"
    assert "listed" not in data["workflow"]


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
def test_render_workflow_present_via_listed_alone() -> None:
    # No locations but a non-empty `listed` still counts as a workflow to render.
    wf = RemediationWorkflow(listed=(ListedFinding(rule="CORE:S:0039", reason="cosmetic", count=2),), summary="s")
    data = format_combined_result(RunContext(), _result(reply=ServerReply(workflow=wf)), _ROOT)
    assert data["workflow"]["locations"] == []
    assert data["workflow"]["listed"] == [{"rule": "CORE:S:0039", "reason": "cosmetic", "count": 2}]


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
def test_render_carries_relations_with_relative_paths() -> None:
    wf = RemediationWorkflow(
        locations=(
            WorkflowLocation(
                order=2,
                element="the `deploy` skill",
                kind="skills",
                loading="on_invocation",
                files=("/proj/.claude/skills/deploy/SKILL.md",),
                relations=(
                    LocationRelation(
                        rule="CORE:C:0044",
                        file="/proj/.claude/skills/deploy/SKILL.md",
                        line=22,
                        partner_file="/proj/CLAUDE.md",
                        partner_line=30,
                        op="dedupe",
                        expect={"keep": ["/proj/CLAUDE.md", 30]},
                    ),
                ),
            ),
        ),
        summary="s",
    )
    loc = format_combined_result(RunContext(), _result(reply=ServerReply(workflow=wf)), Path("/proj"))["workflow"][
        "locations"
    ][0]
    assert loc["relations"] == [
        {
            "rule": "CORE:C:0044",
            "file": ".claude/skills/deploy/SKILL.md",
            "line": 22,
            "partner_file": "CLAUDE.md",
            "partner_line": 30,
            "op": "dedupe",
            "expect": {"keep": ["CLAUDE.md", 30]},
        }
    ]


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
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
