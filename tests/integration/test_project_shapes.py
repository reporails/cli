"""Local findings on small project shapes: what is reported, and at what severity."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.adapters.daemon_socket import UnixDaemonSocket
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import MapStamp
from reporails_cli.interfaces.cli.main import app
from tests.fake_models import no_models

runner = CliRunner()
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "projects"
PROHIBITION_RULES = {"CORE:C:0019", "CORE:C:0022", "CORE:G:0004"}


def _check(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str, *, git: bool = False) -> dict:
    """Run a local-only check on a copy of the fixture, optionally inside a fresh git repository."""
    project = tmp_path / name
    shutil.copytree(FIXTURES / name, project)
    if git:
        subprocess.run(["git", "init", "-q"], cwd=project, check=True)
    monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")
    monkeypatch.chdir(project)
    result = runner.invoke(app, ["check", "-f", "json"])
    assert result.exit_code == 0, result.output
    return json.loads(result.output)


def _findings(data: dict) -> list[tuple[str, int, str]]:
    """(rule, line, severity) of every finding, in the order reported."""
    return [(f["rule"], f["line"], f["severity"]) for v in data["files"].values() for f in v["findings"]]


def _rules(data: dict) -> set[str]:
    return {rule for rule, _line, _severity in _findings(data)}


def _copy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str) -> Path:
    """A copy of the fixture project, checked without a server."""
    project = tmp_path / name
    shutil.copytree(FIXTURES / name, project)
    monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")
    return project


def _git_rows(data: dict) -> list[str]:
    """The files that carry the not-a-git-repository finding."""
    return [name for name, v in data["files"].items() if any(f["rule"] == "CORE:G:0001" for f in v["findings"])]


@pytest.mark.e2e
@pytest.mark.subsys_lint
@pytest.mark.requires_model
def test_documentation_conventions_show_as_one_counted_line_and_json_keeps_each(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _copy(monkeypatch, tmp_path, "split")
    monkeypatch.chdir(project)
    data = json.loads(runner.invoke(app, ["check", "-f", "json"]).output)
    conventions = [f for v in data["files"].values() for f in v["findings"] if f.get("convention")]
    assert len(conventions) >= 5
    assert all(f["message"].startswith("Missing") for f in conventions)

    brief = " ".join(runner.invoke(app, ["check"]).output.split())
    assert f"{len(conventions)} documentation conventions not present" in brief
    assert not [f for f in conventions if f["rule"] in brief]

    verbose = " ".join(runner.invoke(app, ["check", "-v"]).output.split())
    assert "documentation conventions not present" not in verbose
    assert all(f["rule"] in verbose for f in conventions)


def _serve_fixes(monkeypatch: pytest.MonkeyPatch, project: Path) -> None:
    """Stand in for the server's fix list (0.6.2 heal writes only what the server lists): a `format`
    fix on the `build.sh` line of `CLAUDE.md` and one on a line of the settings file."""
    from reporails_cli.core.pipeline.mapping import map_instruction_files
    from reporails_cli.core.platform.dto.diagnostics import LocationFinding, RemediationWorkflow, WorkflowLocation
    from reporails_cli.interfaces.cli import check_flow

    instructions = project / "CLAUDE.md"
    settings = project / ".claude" / "settings.json"
    mapped = map_instruction_files(
        RunContext(),
        project,
        [instructions],
        daemon=UnixDaemonSocket(),
        models=no_models(),
        stamp=MapStamp(),
    )
    line = next(i for i, text in enumerate(instructions.read_text().splitlines(), 1) if "build.sh" in text)
    pi = next(a.position_index for a in mapped.atoms if a.line == line)
    items = (
        LocationFinding("format", str(instructions), line, pi, "code"),
        LocationFinding("format", str(settings), 1, None, "code"),
    )
    location = WorkflowLocation(1, "main", "main", "always", (str(instructions), str(settings)), "", items)
    workflow = RemediationWorkflow(locations=(location,))
    monkeypatch.setattr(check_flow, "_heal_workflow", lambda state: workflow)


@pytest.mark.e2e
@pytest.mark.subsys_heal
@pytest.mark.requires_model
def test_heal_rewrites_the_instruction_file_and_leaves_the_settings_file_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "settings_json"
    shutil.copytree(FIXTURES / "settings_json", project)
    monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("AILS_API_KEY", "test-key")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))  # no stored sign-in or user config is read
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.chdir(project)
    _serve_fixes(monkeypatch, project)
    result = runner.invoke(app, ["check", "--heal", "--cwd", "-f", "json"])
    assert result.exit_code == 0, result.output
    fixed = json.JSONDecoder().raw_decode(result.output[result.output.index('{\n  "auto_fixed"') :])[0]["auto_fixed"]
    assert {Path(f["file_path"]).name for f in fixed} == {"CLAUDE.md"}
    original = (FIXTURES / "settings_json" / ".claude" / "settings.json").read_bytes()
    healed = (project / ".claude" / "settings.json").read_bytes()
    assert healed == original
    assert json.loads(healed)["hooks"]["SessionStart"]
    assert "Run `build.sh` before every commit." in (project / "CLAUDE.md").read_text(encoding="utf-8")
