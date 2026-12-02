"""The rule set a run resolves filters every producer's findings once, where they merge.

A disabled rule and a rule an agent excludes are never reported, whichever producer found
them, nor are its remediation rows, hints, cross-file rows and cross-file counts; a rule one
agent of a multi-agent run leaves out stays when another agent keeps it; a token that names
no rule on disk is kept.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from reporails_cli.core.lint.client_checks import FORMATTING_RULE
from reporails_cli.core.pipeline.assemble import assemble_result
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import (
    CrossFileCoordinate,
    CrossFileFinding,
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


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_formatting_client_check_is_reported_when_its_rule_is_on(tmp_path):
    root = _project(tmp_path, disabled=())
    inp = _inputs(root, client_findings=[_finding(FORMATTING_RULE, check_id="bold")])

    result = assemble_result(RunContext(), inp)

    assert [(f.rule, f.check_id) for f in result.findings] == [(FORMATTING_RULE, "bold")]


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


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize(("name", "silences"), [("CORE:E:0003", True), ("formatting-regime", True), ("bold", False)])
def test_a_directive_names_the_rule_id_or_its_slug(tmp_path, name, silences):
    root = _project(tmp_path, disabled=())
    (root / "CLAUDE.md").write_text(f"# Project\n\nUse Alpine.js here. <!-- ails-disable-line {name} -->\n")
    inp = _inputs(
        root, client_findings=[LocalFinding("CLAUDE.md", 3, "warning", FORMATTING_RULE, "m", check_id="bold")]
    )

    assert (assemble_result(RunContext(), inp).findings == ()) is silences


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


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_the_cross_file_data_stays_when_its_rules_are_on(tmp_path):
    root = _project(tmp_path, disabled=())
    rows = (CrossFileFinding("CLAUDE.md", "a.md", 3, 1, "overlap"),)

    result = assemble_result(RunContext(), _inputs(root, lint_result=_cross_file_served(rows)))

    assert len(result.hints) == 2
    assert len(result.cross_file) == 1
    assert len(result.cross_file_coordinates) == 2
    assert result.stats.cross_file_overlaps == 1
