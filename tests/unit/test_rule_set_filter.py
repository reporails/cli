"""The rule set a run resolves filters every producer's findings once, where they merge.

A disabled rule and a rule an agent excludes are never reported, whichever producer found
them, nor are its remediation rows, hints, cross-file rows and cross-file counts; a rule one
agent of a multi-agent run leaves out stays when another agent keeps it; a token that names
no rule on disk is kept.
"""

from __future__ import annotations

from types import SimpleNamespace


from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import (
    CrossFileCoordinate,
    Diagnostic,
    FileAnalysis,
    Hint,
    ListedFinding,
    LocationFinding,
    LocationRelation,
    RemediationWorkflow,
    RulesetReport,
    WorkflowLocation,
)
from reporails_cli.core.platform.dto.models import LocalFinding
from reporails_cli.core.platform.dto.pipeline import AssembleInputs

_DISABLED = "CORE:E:0003"
_OTHER = "CORE:C:0042"


def _inputs(root, **overrides: object) -> AssembleInputs:
    base: dict[str, object] = {
        "m_findings": [],
        "content_findings": [],
        "client_findings": [],
        "ruleset_map": None,
        "scan_root": root,
        "filter_agents": None,
        "effective_agent": "claude",
        "lint_result": None,
    }
    base["project_config"] = RunContext().project_config(root)
    base.update(overrides)
    return AssembleInputs(**base)  # type: ignore[arg-type]


def _project(tmp_path, disabled: tuple[str, ...] = (_DISABLED,)):
    (tmp_path / "CLAUDE.md").write_text("# Project\n\nUse Alpine.js here.\n", encoding="utf-8")
    ails = tmp_path / ".ails"
    ails.mkdir()
    if disabled:
        (ails / "config.yml").write_text(f"disabled_rules: [{', '.join(disabled)}]\n", encoding="utf-8")
    return tmp_path


def _finding(rule: str, source: str = "client_check", check_id: str = "c") -> LocalFinding:
    return LocalFinding("CLAUDE.md", 3, "warning", rule, "m", source=source, check_id=check_id)


def _rules(result) -> list[str]:
    return [f.rule for f in result.findings]


def _served(root):
    workflow = RemediationWorkflow(
        locations=(
            WorkflowLocation(
                order=1,
                element="CLAUDE.md",
                kind="main",
                loading="session_start",
                files=("CLAUDE.md",),
                findings=(
                    LocationFinding(rule=_DISABLED, file="CLAUDE.md", line=3, pi=None),
                    LocationFinding(rule=_OTHER, file="CLAUDE.md", line=5, pi=None),
                ),
            ),
        ),
        listed=(ListedFinding(rule=_DISABLED, reason="r", count=1), ListedFinding(rule=_OTHER, reason="r", count=1)),
    )
    report = RulesetReport(
        per_file=(
            FileAnalysis(
                file="CLAUDE.md",
                diagnostics=(
                    Diagnostic(file="CLAUDE.md", line=3, severity="warning", rule=_DISABLED, message="m"),
                    Diagnostic(file="CLAUDE.md", line=5, severity="warning", rule=_OTHER, message="m"),
                ),
            ),
        )
    )
    return SimpleNamespace(report=report, hints=(), cross_file_coordinates=(), tier="pro", workflow=workflow)


def _exclude_per_agent(use_agent_configs, excludes: dict[str, list[str]]) -> None:
    use_agent_configs({agent: {"excludes": rules} for agent, rules in excludes.items()}, keep_bundled=True)


_REPEAT = "CORE:C:0040"
_OVERLAP = "CORE:C:0044"


def _cross_file_served(report_rows):
    workflow = RemediationWorkflow(
        locations=(
            WorkflowLocation(
                order=1,
                element="CLAUDE.md",
                kind="main",
                loading="session_start",
                files=("CLAUDE.md",),
                relations=(
                    LocationRelation(rule=_OVERLAP, file="CLAUDE.md", line=3, partner_file="a.md", partner_line=1),
                    LocationRelation(rule=_REPEAT, file="CLAUDE.md", line=5, partner_file="a.md", partner_line=2),
                ),
            ),
        ),
    )
    return SimpleNamespace(
        report=RulesetReport(cross_file=report_rows),
        hints=(
            Hint(file="CLAUDE.md", diagnostic_type=_OVERLAP, count=2),
            Hint(file="CLAUDE.md", diagnostic_type=_REPEAT, count=1),
        ),
        cross_file_coordinates=(
            CrossFileCoordinate("CLAUDE.md", "a.md", "overlap", 2),
            CrossFileCoordinate("CLAUDE.md", "a.md", "repetition", 1),
        ),
        tier="free",
        workflow=workflow,
    )
