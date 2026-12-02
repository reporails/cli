"""The workflow runs of a session as the view lists them: their phases, their agents and their status."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.xray import XrayView
from reporails_cli.core.platform.dto.xray_graph import XrayAgentDetail
from reporails_cli.core.platform.dto.xray_workflows import XrayWorkflow
from reporails_cli.core.xray.derive import tokens_of
from reporails_cli.core.xray.session import XraySession
from tests.unit.xray.test_xray_session import _project, _session, _view

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]

WORKFLOW = "2.1.311-workflow"
FIRST, SECOND = "awf0000000000001", "awf0000000000002"


def _setup(tmp_path: Path) -> tuple[XraySession, Path]:
    session = _session(tmp_path, WORKFLOW, _project(tmp_path))
    return session, tmp_path / WORKFLOW / "session" / "workflows" / "wf_test01.json"


def _edited(record: Path, **changes: object) -> None:
    record.write_text(json.dumps(json.loads(record.read_text()) | changes))


def _run(view: XrayView) -> XrayWorkflow:
    (run,) = view.workflows
    return run


def test_a_record_file_that_is_not_json_shows_the_run_as_not_readable_not_as_running(tmp_path: Path) -> None:
    session, record = _setup(tmp_path)
    record.write_text('{"runId": "wf_test01", "status": "comp')
    run = _run(_view(session))
    assert (run.status, run.status_text) == ("unreadable", "not readable")
    assert run.refusal is not None and "wf_test01.json" in run.refusal
    assert run.agent_count == 2


def _handbacks(view: XrayView) -> dict[str, tuple[str | None, int | None, str | None]]:
    """Each workflow agent's outcome, hand-back size and the source it was sized from."""
    details = {node.id: node.detail for node in view.nodes if node.id in (FIRST, SECOND)}
    return {
        key: (detail.outcome, detail.back.tokens_est, detail.back.source)
        for key, detail in details.items()
        if isinstance(detail, XrayAgentDetail)
    }


def test_a_workflow_agent_hands_back_the_result_its_run_accepted(tmp_path: Path) -> None:
    session, _ = _setup(tmp_path)
    view = _view(session)
    accepted = json.dumps({"status": "built", "note": "PLACEHOLDER-WF-HANDBACK-1"}, indent=2)
    assert _handbacks(view) == {
        FIRST: ("returned", tokens_of(len(accepted)), "handback"),
        SECOND: ("returned", tokens_of(len("PLACEHOLDER-WF-HANDBACK-2")), "handback"),
    }
    edge = next(edge for edge in view.edges if edge.child == FIRST)
    node = next(node for node in view.nodes if node.id == FIRST)
    assert (edge.outcome, edge.back, edge.back_t) == ("returned", tokens_of(len(accepted)), node.end)
    assert session.output(FIRST) == accepted
