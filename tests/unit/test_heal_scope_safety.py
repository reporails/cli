"""Scope-safety guard for `ails check --heal`.

`--heal` writes files. An implicit whole-project rewrite (no target) is refused
before any pipeline work; an explicit target, a `--dry-run` preview, or the
`--cwd` opt-in is required.
"""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from reporails_cli.core.platform.dto.diagnostics import LocationFinding, RemediationWorkflow, WorkflowLocation
from reporails_cli.core.platform.dto.ruleset import Atom, RulesetMap

runner = CliRunner()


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
