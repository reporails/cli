"""The workflow runs of a session as the view lists them: their phases, their agents and their status."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.xray import XrayView
from reporails_cli.core.platform.dto.xray_graph import XrayAgentDetail
from reporails_cli.core.platform.dto.xray_workflows import XrayWorkflow
from reporails_cli.core.xray.session import XraySession
from tests.unit.xray.test_xray_session import _project, _session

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


def _handbacks(view: XrayView) -> dict[str, tuple[str | None, int | None, str | None]]:
    """Each workflow agent's outcome, hand-back size and the source it was sized from."""
    details = {node.id: node.detail for node in view.nodes if node.id in (FIRST, SECOND)}
    return {
        key: (detail.outcome, detail.back.tokens_est, detail.back.source)
        for key, detail in details.items()
        if isinstance(detail, XrayAgentDetail)
    }
