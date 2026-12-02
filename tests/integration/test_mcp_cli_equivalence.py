"""CI equivalence gate: `ails check` and MCP `validate` produce the same finding set.

The terminal `ails check` verb and the `mcp__reporails__validate` tool are two adapters
over one shared pipeline core (`core/pipeline/`). Against the same target they must yield
the same set of `(canonical_rule_id, file, line)` finding tuples — the contract that closes
the MCP↔CLI drift class. This gate fails on any divergence.

The comparison is keyed on the canonical rule id (the `rule` field both formatters emit via
`display_rule_id`), so it cannot false-pass/fail on an unstable key. It is written to ADMIT a
third surface: add that surface's `validate`-shaped payload to the `surfaces` mapping and the
same set-equality holds it to the identical finding set — a third parallel pipeline that
reintroduced drift would redden here.

Runs offline (the server lint is stubbed to `None`) so the compared sets are the
deterministic local finding set both surfaces compute identically.

Both surfaces are invoked in whole-project mode: MCP `validate(P)` treats `P` as the
project root, and the CLI equivalent is `cd P && ails check` (no scoping path). `ails
check <dir>` with an explicit directory that differs from the cwd is a *scoped* operation
by CLI design — it skips project-aggregate checks — which is an input-parameterization
difference the equivalence contract excludes, not a coverage drift.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.cli.main import app
from reporails_cli.interfaces.mcp import tools, validate_targets
from tests.fake_models import no_models

runner = CliRunner()

_has_onnx_model = (
    Path(__file__).resolve().parents[2]
    / "src"
    / "reporails_cli"
    / "bundled"
    / "models"
    / "minilm-l6-v2"
    / "onnx"
    / "model.onnx"
).exists()
requires_model = pytest.mark.skipif(not _has_onnx_model, reason="Bundled ONNX model not available")


def _rules_installed() -> bool:
    from reporails_cli.core.platform.config.config import get_rules_path

    return (get_rules_path() / "core").exists()


requires_rules = pytest.mark.skipif(not _rules_installed(), reason="Rules framework not installed")


def _finding_tuples(payload: dict) -> set[tuple[str, str, int]]:
    """Extract the canonical `(rule_id, file, line)` finding tuples from a validate-shaped payload."""
    files = payload.get("files", {})
    return {
        (finding["rule"], file_path, finding["line"])
        for file_path, entry in files.items()
        for finding in entry.get("findings", [])
    }


def _cli_payload(project: Path) -> dict:
    # Whole-project mode — run from inside the project with no scoping path, matching
    # MCP `validate(project)`. An explicit `ails check <dir>` (dir != cwd) is scoped.
    cwd = os.getcwd()
    os.chdir(project)
    try:
        result = runner.invoke(app, ["check", "-f", "json"])
    finally:
        os.chdir(cwd)
    assert result.exit_code in (0, 1), result.output  # 1 = findings present (default is strict-less)
    return json.loads(result.output)


def _mcp_payload(project: Path) -> dict:
    return tools.run_pipeline_for_path(
        str(project), full=True, project_root=project, run=RunContext(), models=no_models()
    )[0]


def _isolate_global_config(monkeypatch, tmp_path: Path) -> None:
    """Point the global config at a path that can't exist, so the machine's real
    `~/.reporails/config.yml` (`default_agent`, `tier`, ...) never leaks into a fixture
    project that doesn't set its own `.ails/config.yml` value -- these tests assert exact
    empty-project / unknown-agent shapes that a stray global `default_agent` would mask."""
    monkeypatch.setattr(
        "reporails_cli.core.platform.config.config.get_global_config_path",
        lambda: tmp_path / "unused-global-config.yml",
    )


@requires_rules
@pytest.mark.integration
@pytest.mark.subsys_server
def test_typo_default_agent_surfaces_as_unknown_agent_on_both_surfaces(tmp_path, monkeypatch) -> None:
    """A typo'd `default_agent: cluade` — the CLI exits with "Unknown agent:
    cluade" via `_validate_agent` before ever discovering files; MCP must surface the same
    fact structurally instead of masking the misconfiguration as "No instruction files"."""
    _isolate_global_config(monkeypatch, tmp_path)
    project = tmp_path / "proj"
    (project / ".ails").mkdir(parents=True)
    (project / "CLAUDE.md").write_text("# Claude\n\nSome guidance for Claude Code.\n", encoding="utf-8")
    (project / ".ails" / "config.yml").write_text("default_agent: cluade\n", encoding="utf-8")

    cwd = os.getcwd()
    os.chdir(project)
    try:
        result = runner.invoke(app, ["check", "-f", "json"])
    finally:
        os.chdir(cwd)
    assert result.exit_code == 2
    assert "Unknown agent: cluade" in result.output

    mcp_payload = tools.run_pipeline_for_path(
        str(project), full=True, project_root=project, run=RunContext(), models=no_models()
    )[0]
    assert mcp_payload.get("error") == "Unknown agent: cluade"
    assert "known_agents" in mcp_payload


@requires_model
@requires_rules
@pytest.mark.integration
@pytest.mark.subsys_server
def test_a_target_resolves_to_the_files_ails_check_checks(tmp_path: Path, monkeypatch) -> None:
    """`validate(targets=["skills"])` keeps the locations of exactly the files `ails check skills`
    checks: both read the token through one resolver, against the same project. Each skill target
    also names its whole folder."""
    monkeypatch.setattr(
        "reporails_cli.core.platform.adapters.api_client.AilsClient.lint",
        lambda self, *args, **kwargs: None,
    )
    _isolate_global_config(monkeypatch, tmp_path)
    project = tmp_path / "proj"
    (project / ".claude" / "agents").mkdir(parents=True)
    (project / "CLAUDE.md").write_text("# Project\n\nRun `pytest` before committing.\n")
    (project / ".claude" / "agents" / "reviewer.md").write_text("# Reviewer\n\nReview the diff.\n")
    for name in ("backlog", "release"):
        skill = project / ".claude" / "skills" / name / "SKILL.md"
        skill.parent.mkdir(parents=True)
        skill.write_text(f"# {name}\n\nUse this skill for {name} work.\n")

    cwd = os.getcwd()
    os.chdir(project)
    try:
        result = runner.invoke(app, ["check", "skills", "-f", "json"])
    finally:
        os.chdir(cwd)
    assert result.exit_code in (0, 1), result.output
    cli_files = {str((project / rel).resolve()) for rel in json.loads(result.output)["files"]}

    resolved = validate_targets.resolve_validate_targets(RunContext(), ("skills",), project.resolve())
    assert not isinstance(resolved, dict), resolved
    files, dirs = resolved.files, resolved.dirs
    assert dirs == {(project / ".claude" / "skills" / n).resolve() for n in ("backlog", "release")}
    assert (
        {str(p) for p in files}
        == cli_files
        == {str((project / ".claude" / "skills" / n / "SKILL.md").resolve()) for n in ("backlog", "release")}
    )


def _two_agent_project(tmp_path: Path, body: str) -> Path:
    """A project Claude and Codex both claim: one file each, plus each agent's marker."""
    project = tmp_path / "proj"
    (project / ".claude").mkdir(parents=True)
    (project / ".codex").mkdir()
    (project / ".claude" / "settings.json").write_text("{}\n", encoding="utf-8")
    (project / ".codex" / "config.toml").write_text('model = "x"\n', encoding="utf-8")
    (project / "CLAUDE.md").write_text(body, encoding="utf-8")
    (project / "AGENTS.md").write_text(body, encoding="utf-8")
    return project


def _rule_counts(payload: dict, rule_id: str) -> int:
    return sum(1 for rule, _file, _line in _finding_tuples(payload) if rule == rule_id)
