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

from reporails_cli.core.heal.apply import heal_remap, heal_workflow_within
from reporails_cli.core.platform.adapters.project_environment import LocalProjectEnvironment
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import LocationFinding, RemediationWorkflow, WorkflowLocation
from reporails_cli.core.platform.dto.ruleset import Atom, RulesetMap
from reporails_cli.interfaces.cli.main import app
from tests.fake_daemon import FakeDaemonTransport
from tests.fake_models import no_models
from tests.keyed_heal import keyed_fixes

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
@pytest.mark.parametrize("dot", [".", "./"])
def test_heal_against_dot_is_refused(dot: str) -> None:
    """`ails check . --heal` resolves to the whole project root with no narrowing,
    so it is refused like a bare `--heal` (a non-empty target is not enough)."""
    result = runner.invoke(app, ["check", dot, "--heal"])
    assert result.exit_code == 2
    assert "needs an explicit target" in result.stdout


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
@pytest.mark.parametrize("second", ["CLAUDE.md", "skills"])
def test_heal_dot_plus_token_still_refused(second: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`ails check . <token> --heal`: the `.` keeps every file in scope, so a second
    narrower token must NOT rescue the whole-project rewrite — it is still refused.
    Regression: a second token previously flipped `whole_project_heal` to False.

    Runs in an isolated cwd carrying a CLAUDE.md so the second token resolves to a
    real in-tree target (a file, or the detected agent's `skills` capability);
    otherwise a "path not found" exits before the scope guard, which made this test
    depend on the runner's cwd happening to carry a root CLAUDE.md."""
    monkeypatch.chdir(tmp_path)
    Path("CLAUDE.md").write_text("# Project\n", encoding="utf-8")
    result = runner.invoke(app, ["check", ".", second, "--heal"])
    assert result.exit_code == 2
    assert "needs an explicit target" in result.stdout


@pytest.mark.unit
@pytest.mark.subsys_heal
@pytest.mark.requires_model
def test_heal_leaves_files_in_heal_exclude_unchanged(tmp_path: object) -> None:
    """`ails check --heal` skips every file `heal_exclude` matches: the fixable line in
    `CLAUDE.md` is rewritten, the same line in `archive/CLAUDE.md` stays byte-identical."""
    from pathlib import Path

    from reporails_cli.core.platform.dto.diagnostics import LocationFinding, RemediationWorkflow, WorkflowLocation
    from reporails_cli.core.platform.dto.ruleset import Atom, RulesetMap

    base = Path(str(tmp_path))
    (base / ".ails").mkdir()
    (base / ".ails" / "config.yml").write_text('heal_exclude: ["archive/**"]\n', encoding="utf-8")
    (base / "archive").mkdir()
    kept, archived = base / "CLAUDE.md", base / "archive" / "CLAUDE.md"
    for path in (kept, archived):
        path.write_text("# Doc\nRun pyproject.toml here.\n", encoding="utf-8")
    archived_before = archived.read_bytes()
    atoms = tuple(
        Atom(
            line=2,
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
        for path in (kept, archived)
    )
    rmap = RulesetMap(schema_version="1", embedding_model="m", generated_at="now", files=(), atoms=atoms)

    rows = tuple(LocationFinding("format", str(p), 2, 0, "code") for p in (kept, archived))
    wf = RemediationWorkflow(locations=(WorkflowLocation(1, "main", "main", "always", (), "", rows),))
    fixes = keyed_fixes(
        RunContext(),
        rmap,
        base,
        wf,
        dry_run=False,
        allowed_files=[kept, archived],
        suppressed={},
    ).fixes

    assert archived.read_bytes() == archived_before
    assert "`pyproject.toml`" in kept.read_text(encoding="utf-8")
    assert {Path(f["file_path"]).resolve() for f in fixes} == {kept.resolve()}


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_a_bare_heal_exclude_name_drops_only_the_root_file(tmp_path: object) -> None:
    """`heal_exclude: [CLAUDE.md]` is anchored at the project root: a nested `sub/CLAUDE.md` stays writable."""
    from pathlib import Path

    from reporails_cli.core.heal.apply import allowed_set

    base = Path(str(tmp_path)).resolve()
    (base / ".ails").mkdir()
    (base / ".ails" / "config.yml").write_text("heal_exclude: [CLAUDE.md]\n", encoding="utf-8")
    (base / "sub").mkdir()
    files = [base / "CLAUDE.md", base / "sub" / "CLAUDE.md"]
    for f in files:
        f.write_text("# Doc\n", encoding="utf-8")

    assert allowed_set(RunContext(), base, files, RunContext().project_config(base).heal_exclude) == {
        base / "sub" / "CLAUDE.md"
    }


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
@pytest.mark.requires_model
def test_single_file_heal_writes_only_the_named_file_not_what_it_imports(tmp_path: Path) -> None:
    """Healing `CLAUDE.md`, which `@import`s `docs/rules.md`, rewrites `CLAUDE.md` alone: the imported file
    is left byte-identical (one named file = one written file)."""
    base = tmp_path.resolve()
    (base / "docs").mkdir()
    main, imported = base / "CLAUDE.md", base / "docs" / "rules.md"
    main.write_text("# Doc\n@docs/rules.md\nRun pyproject.toml here.\n", encoding="utf-8")
    imported.write_text("# Rules\n\nRun pyproject.toml here.\n", encoding="utf-8")
    imported_before = imported.read_bytes()
    rmap, wf = _two_file_map(main, imported)

    run = RunContext()
    root = run.configured_root(base)
    fixes = heal_workflow_within(
        run,
        rmap,
        wf,
        main,
        root,
        environment_for=LocalProjectEnvironment,
        remap=heal_remap(run, root.root, FakeDaemonTransport(), no_models(), frozenset()),
    ).fixes

    assert imported.read_bytes() == imported_before
    assert "`pyproject.toml`" in main.read_text(encoding="utf-8")
    assert {Path(f["file_path"]).resolve() for f in fixes} == {main}
