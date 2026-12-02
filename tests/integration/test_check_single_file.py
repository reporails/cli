"""End-to-end coverage for `ails check <single-file>` discovery scope.

`ails check <file>` was enumerating user-scope
`~/.claude/CLAUDE.md` even when the operator named one explicit project
file. The display surfaced findings from a file the operator hadn't
asked about; per-file count and summary count failed to reconcile.

The fix narrows the display to `{target.resolve()}` when arg1 is an
existing file path (not capability mode), reusing the existing
`filter_result_to_paths` machinery.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli.main import app

runner = CliRunner()


_VIOLATION_LADEN = (
    "# Project\n\n"
    "You must always use the API key for authentication.\n"
    "Do not ever hardcode credentials in the source code.\n"
    "Never commit secrets to the repository under any circumstances whatsoever here.\n"
)


def _claude_findings(data: dict) -> int:
    """Count findings attributed to the project CLAUDE.md in a check JSON payload."""
    files = data.get("files", {})
    return sum(len(v.get("findings", [])) for k, v in files.items() if k.endswith("CLAUDE.md"))


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_single_file_scan_finds_violations(tmp_path: Path, monkeypatch) -> None:
    """Regression: `ails check <file>` on a non-clean CLAUDE.md returns findings, not 'No findings.'

    Before the scan_root-normalization fix, a single-file target classified
    as empty (no file_type), so no rules applied and the scan returned zero
    findings even when the file had real violations.

    Run from the project directory with a relative target — the canonical
    usage — so path normalization stays single-drive (on Windows pytest's
    tmp_path and the repo checkout can land on different drives, which breaks
    the cross-drive `relative_to` the display filter relies on).
    """
    project = tmp_path / "proj"
    project.mkdir()
    (project / "CLAUDE.md").write_text(_VIOLATION_LADEN, encoding="utf-8")
    monkeypatch.chdir(project)

    result = runner.invoke(app, ["check", "CLAUDE.md", "--agent", "claude", "-f", "json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert _claude_findings(data) > 0, "single-file scan surfaced no findings for a non-clean CLAUDE.md"


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
def test_single_file_scan_matches_whole_project(tmp_path: Path) -> None:
    """A single-file scan and a whole-project scan agree on findings for that file."""
    project = tmp_path / "proj"
    project.mkdir()
    (project / "CLAUDE.md").write_text(_VIOLATION_LADEN, encoding="utf-8")

    target = project / "CLAUDE.md"
    single = runner.invoke(app, ["check", str(target), "--agent", "claude", "-f", "json"])
    whole = runner.invoke(app, ["check", str(project), "--agent", "claude", "-f", "json"])
    assert single.exit_code == 0, single.output
    assert whole.exit_code == 0, whole.output

    assert _claude_findings(json.loads(single.stdout)) == _claude_findings(json.loads(whole.stdout))


def _nested_project(tmp_path: Path, *, sub_has_config_dir: bool) -> Path:
    """A project with a root `CLAUDE.md` + `.claude/` and a `sub/CLAUDE.md` (optionally with its own `.claude/`)."""
    project = tmp_path / "b3proj"
    (project / ".git").mkdir(parents=True)
    (project / ".claude" / "rules").mkdir(parents=True)
    (project / "CLAUDE.md").write_text(
        "# Project\n\nRun `uv run pytest tests/` before every commit.\n", encoding="utf-8"
    )
    (project / ".claude" / "rules" / "style.md").write_text(
        '---\npaths: ["**/*.py"]\n---\n# Style\n\nUse type hints.\n', encoding="utf-8"
    )
    sub = project / "sub"
    sub.mkdir()
    (sub / "CLAUDE.md").write_text(_VIOLATION_LADEN, encoding="utf-8")
    if sub_has_config_dir:
        (sub / ".claude").mkdir()
    return project


def _classification(data: dict) -> tuple[list[str], list[tuple[str, int]], str, dict[str, list[tuple]]]:
    """File keys, surfaces, level and per-file findings of a check JSON payload."""
    findings = {
        key: sorted((f["rule"], f["line"], f["severity"], f["message"]) for f in entry["findings"])
        for key, entry in data["files"].items()
    }
    surfaces = [(s["name"], s["file_count"]) for s in data["surface_health"]]
    return sorted(data["files"]), surfaces, data["level"], findings


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
@pytest.mark.requires_model
def test_explicit_subagent_memory_target_reaches_user_scope(tmp_path: Path, monkeypatch) -> None:
    """`ails check subagent_memory` reaches global `~/.claude/agent-memory/` files.

    Regression guard for the cap_paths union: a whole-project scan excludes
    cross-project subagent memory, so without the union the intersection drops
    the global files and the run bails with "No instruction files found". The
    explicit capability target must re-include them.
    """
    home = tmp_path / "home"
    agent_mem = home / ".claude" / "agent-memory" / "lead"
    agent_mem.mkdir(parents=True)
    (agent_mem / "note.md").write_text("# Lead memory\n\nPin every dependency.\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # `Path.home()` reads USERPROFILE on Windows, not HOME

    project = tmp_path / "proj"
    project.mkdir()
    (project / "CLAUDE.md").write_text("# Project\n\nUse the API key.\n", encoding="utf-8")
    monkeypatch.chdir(project)

    result = runner.invoke(app, ["check", "subagent_memory", "--agent", "claude", "-f", "json"])
    assert result.exit_code == 0, result.output
    assert "No instruction files found" not in result.output
    data = json.loads(result.stdout)
    paths = data.get("capability_paths", [])
    assert any("agent-memory" in p for p in paths), f"global subagent_memory not reached: {paths}"


@pytest.mark.e2e
@pytest.mark.subsys_cli_ux
def test_mixed_agent_capability_target_errors_clearly(tmp_path: Path, monkeypatch) -> None:
    """A capability target on a multi-agent repo (no resolved agent) errors clearly.

    Regression: it used to degrade to `generic`, yielding "capability X is not
    declared for agent generic" or "Create a AGENTS.md" — misleading when the
    files exist. Now it names the detected agents and asks for `--agent`.
    """
    project = tmp_path / "proj"
    project.mkdir()
    (project / "CLAUDE.md").write_text("# Claude\n\nUse the key.\n", encoding="utf-8")
    gh = project / ".github"
    gh.mkdir()
    (gh / "copilot-instructions.md").write_text("# Copilot\n\nUse the key.\n", encoding="utf-8")
    monkeypatch.chdir(project)

    result = runner.invoke(app, ["check", "skills"])
    assert result.exit_code == 2, result.output
    assert "multiple agents detected" in result.output
    assert "--agent" in result.output

    # Explicit --agent bypasses the mixed-agent guard (no false 'multiple agents').
    forced = runner.invoke(app, ["check", "skills", "--agent", "claude"])
    assert "multiple agents detected" not in forced.output
