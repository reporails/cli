"""A directive inside an imported file silences its own line only; suppressed findings leave the workflow too."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.suppression import apply_suppressions
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import (
    FindingItem,
    LocationFinding,
    LocationRelation,
    WorkflowLocation,
)
from reporails_cli.core.platform.dto.platform import CombinedResult

STYLE = "# Style\n\nKeep diffs small.{a}\n\nUse tabs.{b}\n\nPrefer clarity.{c}\n"


def _directive(rule: str) -> str:
    return f" <!-- ails-disable-line {rule} -->"


def _project(tmp_path: Path, a: str = "", b: str = "", c: str = "", import_line_suffix: str = "") -> Path:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "style.md").write_text(STYLE.format(a=a, b=b, c=c), encoding="utf-8")
    (tmp_path / "CLAUDE.md").write_text(f"# Project\n\n@docs/style.md{import_line_suffix}\n", encoding="utf-8")
    return tmp_path


# The three imported instructions as the service reports them: all on the import line (3), by position index.
PLACES = {
    ("CLAUDE.md", 1): ("docs/style.md", 3),
    ("CLAUDE.md", 2): ("docs/style.md", 5),
    ("CLAUDE.md", 3): ("docs/style.md", 7),
}


def _findings() -> tuple[FindingItem, ...]:
    return tuple(
        FindingItem("CLAUDE.md", 3, "warning", rule, f"{rule} on {pi}", source="server", pi=pi)
        for rule in ("CORE:C:0042", "CORE:E:0004")
        for pi in (1, 2, 3)
    )


def _survivors(result: CombinedResult) -> set[tuple[str, int | None]]:
    return {(f.rule, f.pi) for f in result.findings}


def _apply(root: Path, result: CombinedResult) -> CombinedResult:
    return apply_suppressions(RunContext(), result, project_root=root, imported=PLACES)


def _combined(**kw: object) -> CombinedResult:
    return CombinedResult(findings=_findings(), **kw)  # type: ignore[arg-type]


def _loc(order: int, file: str, *rules: tuple[str, int, int | None], relations: tuple[LocationRelation, ...] = ()):
    return WorkflowLocation(
        order=order,
        element=file,
        kind="main",
        loading="always",
        files=(file,),
        findings=tuple(LocationFinding(r, file, line, pi, "m", "r") for r, line, pi in rules),
        relations=relations,
    )


def _no_position_project(tmp_path: Path, style: str) -> Path:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "style.md").write_text(style, encoding="utf-8")
    (tmp_path / "CLAUDE.md").write_text("# Project\n\n@docs/style.md\n", encoding="utf-8")
    return tmp_path


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.module("src/reporails_cli/core/lint/suppression.py")
def test_directives_under_one_import_merge_for_findings_without_position(tmp_path: Path) -> None:
    style = (
        f"# Style\n\nNever push to main directly.{_directive('CORE:E:0006')}\n\n"
        f"Never force push.{_directive('CORE:E:0001')}\n"
    )
    root = _no_position_project(tmp_path, style)
    findings = (
        FindingItem("CLAUDE.md", 3, "warning", "CORE:E:0006", "x"),
        FindingItem("CLAUDE.md", 3, "warning", "CORE:E:0001", "x"),
        FindingItem("CLAUDE.md", 3, "warning", "CORE:C:0042", "x", pi=1),
        FindingItem("CLAUDE.md", 3, "warning", "CORE:E:0006", "x", pi=2),
    )
    places = {("CLAUDE.md", 1): ("docs/style.md", 3), ("CLAUDE.md", 2): ("docs/style.md", 5)}
    out = apply_suppressions(RunContext(), CombinedResult(findings=findings), project_root=root, imported=places)
    assert [(f.rule, f.pi) for f in out.findings] == [("CORE:C:0042", 1), ("CORE:E:0006", 2)]
