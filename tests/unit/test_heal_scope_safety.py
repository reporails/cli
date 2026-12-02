"""Scope-safety guard for `ails check --heal`.

`--heal` writes files. An implicit whole-project rewrite (no target) is refused
before any pipeline work; an explicit target, a `--dry-run` preview, or the
`--cwd` opt-in is required.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.heal.apply import heal_scope_files
from reporails_cli.core.platform.dto.diagnostics import LocationFinding, RemediationWorkflow, WorkflowLocation
from reporails_cli.core.platform.dto.ruleset import Atom, RulesetMap
from reporails_cli.interfaces.cli.main import app

runner = CliRunner()


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_heal_without_target_is_refused() -> None:
    """Bare `ails check --heal` (whole-project, no target) exits 2 and writes nothing.

    The guard fires before the pipeline runs, so this stays fast and ML-free.
    """
    result = runner.invoke(app, ["check", "--heal"])
    assert result.exit_code == 2
    assert "needs an explicit target" in result.stdout


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_has_api_key_true_with_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """`--heal` is gated on auth; an env key reads as authenticated."""
    from reporails_cli.core.platform.config.api_key import has_api_key

    monkeypatch.setenv("AILS_API_KEY", "k")
    assert has_api_key() is True


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_has_api_key_false_when_anonymous(monkeypatch: pytest.MonkeyPatch) -> None:
    """No env key + isolated HOME (no credentials) reads as anonymous — `--heal` is gated off."""
    from reporails_cli.core.platform.config.api_key import has_api_key

    assert has_api_key() is False


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_heal_refusal_is_json_parseable_under_json_format() -> None:
    """Under `-f json` the refusal is a parseable JSON error, not Rich text — a
    machine consumer still gets structured output (exit 2)."""
    result = runner.invoke(app, ["check", "--heal", "-f", "json"])
    assert result.exit_code == 2
    payload = json.loads(result.stdout)
    assert payload["error"] == "heal_requires_target"


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_single_file_heal_refuses_a_symlink_to_a_file_outside_the_project(tmp_path: Path) -> None:
    """A single-file heal target is itself a symlink out of the project: its real path is not within the
    bound heal takes for a file scope (the project), so heal never writes through it."""
    from reporails_cli.core.heal.apply import heal_bound, resolved_within

    project = tmp_path / "proj"
    project.mkdir()
    outside = tmp_path / "outside.md"
    outside.write_text("keep\n", encoding="utf-8")
    link = project / "CLAUDE.md"
    link.symlink_to(outside)
    inside = project / "AGENTS.md"
    inside.write_text("ok\n", encoding="utf-8")

    assert not resolved_within(link, heal_bound(link, project))
    assert resolved_within(inside, heal_bound(inside, project))
    assert resolved_within(link, heal_bound(project, project)) is False


def _two_file_map(main: Path, imported: Path) -> tuple[RulesetMap, RemediationWorkflow]:
    """A map with one fixable line in each of two files, and the workflow that lists both."""
    atoms = tuple(
        Atom(
            line=3,
            text="Run pyproject.toml here.",
            plain_text="Run pyproject.toml here.",
            kind="paragraph",
            charge="NEUTRAL",
            charge_value=0,
            modality="none",
            specificity="abstract",
            unformatted_code=["pyproject.toml"],
            file_path=str(path),
        )
        for path in (main, imported)
    )
    rmap = RulesetMap(schema_version="1", embedding_model="m", generated_at="now", files=(), atoms=atoms)
    rows = tuple(LocationFinding("format", str(p), 3, 0, "code") for p in (main, imported))
    return rmap, RemediationWorkflow(locations=(WorkflowLocation(1, "main", "main", "always", (), "", rows),))


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_heal_scope_files_names_one_file_for_a_file_scope(tmp_path: Path) -> None:
    """The file list `ails check <file> --heal` writes is the named file alone; a folder scope keeps every
    file under it and a file whose real path escapes the project is dropped."""
    project = (tmp_path / "proj").resolve()
    (project / "docs").mkdir(parents=True)
    main, imported = project / "CLAUDE.md", project / "docs" / "rules.md"
    for f in (main, imported):
        f.write_text("# Doc\n", encoding="utf-8")
    outside = tmp_path / "outside.md"
    outside.write_text("keep\n", encoding="utf-8")
    link = project / "AGENTS.md"
    link.symlink_to(outside)

    assert heal_scope_files([main, imported], main, project) == [main]
    assert heal_scope_files([main, imported], project / "docs", project) == [imported]
    assert heal_scope_files([main, imported], project, project) == [main, imported]
    assert heal_scope_files([link, main], link, project) == []


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_heal_scope_outside_counts_only_real_escapes_not_left_alone_imports(tmp_path: Path) -> None:
    """A named-file heal leaves an import alone without calling it outside the scope; only a file whose
    real path escapes the project is reported as outside."""
    from reporails_cli.core.heal.apply import heal_scope_outside

    project = (tmp_path / "proj").resolve()
    (project / "docs").mkdir(parents=True)
    main, imported = project / "CLAUDE.md", project / "docs" / "rules.md"
    for f in (main, imported):
        f.write_text("# Doc\n", encoding="utf-8")
    outside = tmp_path / "outside.md"
    outside.write_text("keep\n", encoding="utf-8")
    link = project / "AGENTS.md"
    link.symlink_to(outside)

    assert heal_scope_outside([main, imported], main, project) == []
    assert heal_scope_outside([main, imported, link], project, project) == [link]
