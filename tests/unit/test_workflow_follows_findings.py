"""The remediation workflow stays consistent with the findings the user is shown.

A finding removed after the reply arrived (silenced by a directive, or dropped on a surface its
rule does not apply to) leaves the workflow's locations, its summary and its listed counts in
agreement with the findings that remain.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from reporails_cli.core.lint.suppression import apply_suppressions, apply_surface_mutations
from reporails_cli.core.platform.adapters.workflow_wire import deserialize_workflow
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FindingItem, RemediationWorkflow
from reporails_cli.core.platform.dto.platform import CombinedResult, CombinedStats, ServerReply

E4 = "CORE:E:0004"
D3 = "CORE:D:0003"


def _row(rule: str, file: str, line: int = 2) -> dict[str, Any]:
    return {
        "rule": rule,
        "file": file,
        "line": line,
        "pi": 0,
        "message": "m",
        "remedy": "r",
        "impact_tier": "gate_mover",
        "members": [],
    }


def _loc(order: int, kind: str, file: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "order": order,
        "element": file,
        "kind": kind,
        "loading": "always",
        "files": [file],
        "findings": rows,
    }


def _workflow(locations: list[dict[str, Any]], listed: list[dict[str, Any]] | None = None) -> RemediationWorkflow:
    wf = deserialize_workflow({"workflow": {"summary": "stale", "locations": locations, "listed": listed or []}})
    assert wf is not None
    return wf


def _item(rule: str, file: str, line: int = 2, source: str = "server") -> FindingItem:
    return FindingItem(file=file, line=line, severity="warning", rule=rule, message="m", source=source, pi=0)


def _result(items: list[FindingItem], workflow: RemediationWorkflow) -> CombinedResult:
    return CombinedResult(
        findings=tuple(items), stats=CombinedStats(total_findings=len(items)), reply=ServerReply(workflow=workflow)
    )


def _project(tmp_path: Path, silenced: dict[str, str]) -> Path:
    for name, rule in silenced.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(f"# T\nA line. <!-- ails-disable-line {rule} -->\n", encoding="utf-8")
    return tmp_path


def _listed_entry(rule: str, count: int) -> dict[str, Any]:
    return {"rule": rule, "reason": "no_remedy", "count": count, "why": ""}


def _memory_rules() -> dict[str, Any]:
    return {D3: SimpleNamespace(surface_mutations={"memory": {"applies": False}})}


def _two_line_project(tmp_path: Path, silenced_lines: tuple[bool, bool]) -> Path:
    tag = f" <!-- ails-disable-line {D3} -->"
    lines = [f"A line.{tag if silenced_lines[0] else ''}", f"Another line.{tag if silenced_lines[1] else ''}"]
    (tmp_path / "CLAUDE.md").write_text("# T\n" + "\n".join(lines) + "\n", encoding="utf-8")
    return tmp_path


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
def test_two_rows_merged_into_one_finding_and_silenced_remove_the_listed_rule(tmp_path: Path) -> None:
    wf = _workflow([_loc(1, "main", "CLAUDE.md", [_row(E4, "CLAUDE.md", 9)])], [_listed_entry(D3, 2)])
    root = _two_line_project(tmp_path, (True, False))
    items = [_item(E4, "CLAUDE.md", 9), _item(D3, "CLAUDE.md", 2)]

    out = apply_suppressions(RunContext(), _result(items, wf), project_root=root)

    assert out.reply.workflow.listed == ()


@pytest.mark.unit
@pytest.mark.subsys_diagnostic
def test_a_surface_that_drops_nothing_leaves_the_workflow_untouched(tmp_path: Path) -> None:
    wf = _workflow([_loc(1, "main", "CLAUDE.md", [_row(D3, "CLAUDE.md")])], [_listed_entry(D3, 1)])
    result = _result([_item(D3, "CLAUDE.md")], wf)

    assert apply_surface_mutations(RunContext(), result, _memory_rules(), project_root=tmp_path) is result
