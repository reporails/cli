"""`ails xray`'s refusals: each ends before any page starts, with the message and exit code the user reads."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.eventbus.session_lookup import session_transcript
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.cli.main import app

pytestmark = [
    pytest.mark.unit,
    pytest.mark.subsys_xray,
    pytest.mark.module(
        "src/reporails_cli/interfaces/cli/xray_command.py", "src/reporails_cli/core/eventbus/session_lookup.py"
    ),
]

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "eventbus" / "transcript" / "2.1.308" / "session.jsonl"


@pytest.fixture(name="project")
def _project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    root = tmp_path / "proj"
    root.mkdir()
    monkeypatch.chdir(root)
    return root.resolve()


@pytest.mark.subsys_cli_ux
@pytest.mark.subsys_eventbus
def test_an_unknown_session_names_the_id_and_the_folder(project: Path) -> None:
    transcript = session_transcript(RunContext().home().user_home, project, "real")
    transcript.parent.mkdir(parents=True)
    shutil.copy(FIXTURE, transcript)
    result = CliRunner().invoke(app, ["xray", "--session", "nosuch", "--no-open"])
    assert (
        result.exit_code == 2
        and f"Error: no session nosuch for {project}; run it in the folder Claude Code was started in" in result.output
    )
