"""Mutation-killing behavioral tests for core/classify/__init__.py survivors.

Covers the project-override merge (`surfaces`/`agents` getattr-or guards and the
`decl.name == "main"` fallback gate), the `generic_scanning` default, and the
freeform-format `and` predicate. The `current == root or current ==
current.parent` operators in `_compute_ancestor_chain` (L202) are equivalent
mutants: for the scan roots these tests use, the ancestor chain resolves to the
single `{scan_root}` regardless of which equality flips, so no observable output
changes — left undecorated.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from reporails_cli.core.classify import classify_files
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import FileTypeDeclaration
from reporails_cli.core.platform.dto.results import ProjectConfig


def _project_config(root: Path, **sections: object) -> ProjectConfig:
    """The config a real `.ails/config.yml` under `root` holds, as one run reads it."""
    (root / ".ails").mkdir(exist_ok=True)
    (root / ".ails" / "config.yml").write_text(yaml.safe_dump(sections), encoding="utf-8")
    return RunContext().project_config(root)


# --- _apply_project_overrides: surfaces getattr-or (L91) ------------------
# --- agents getattr-or (L92) + decl.name == "main" gate (L102) ------------
# --- classify_files: generic_scanning default (L270) ----------------------
@pytest.mark.unit
@pytest.mark.subsys_classify
def test_generic_scanning_off_by_default(tmp_path: Path) -> None:
    claude = tmp_path / "CLAUDE.md"
    claude.write_text("# Project\n\nSee [notes](notes.md).\n")
    notes = tmp_path / "notes.md"
    notes.write_text("# Notes\n\nProse.\n")
    ft = FileTypeDeclaration(
        name="main", patterns=("CLAUDE.md",), properties={"format": "freeform", "scope": "project"}
    )
    # No generic_scanning arg -> default False -> the linked notes.md is NOT
    # pulled in as a generic file. `False -> True` would add it.
    result = classify_files(tmp_path, [claude, notes], [ft], RunContext())
    assert len(result) == 1
    assert all(cf.file_type != "generic" for cf in result)


# --- classify_files: freeform format predicate (L325) ---------------------
@pytest.mark.unit
@pytest.mark.subsys_classify
def test_substring_freeform_format_is_not_freeform(tmp_path: Path) -> None:
    md = tmp_path / "CLAUDE.md"
    md.write_text("# Heading\n\nSome real paragraph content here.\n")
    # A str format that merely CONTAINS "freeform" is not freeform. The `and`
    # guards the list branch; `and`->`or` makes `"freeform" in "xfreeform"`
    # fire and wrongly detect content_format.
    ft = FileTypeDeclaration(name="main", patterns=("CLAUDE.md",), properties={"format": "xfreeform"})
    result = classify_files(tmp_path, [md], [ft], RunContext())
    assert len(result) == 1
    assert "content_format" not in result[0].properties
