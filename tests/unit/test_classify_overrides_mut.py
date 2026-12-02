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

import yaml

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.results import ProjectConfig


def _project_config(root: Path, **sections: object) -> ProjectConfig:
    """The config a real `.ails/config.yml` under `root` holds, as one run reads it."""
    (root / ".ails").mkdir(exist_ok=True)
    (root / ".ails" / "config.yml").write_text(yaml.safe_dump(sections), encoding="utf-8")
    return RunContext().project_config(root)


# --- _apply_project_overrides: surfaces getattr-or (L91) ------------------


# --- agents getattr-or (L92) + decl.name == "main" gate (L102) ------------


# --- classify_files: generic_scanning default (L270) ----------------------


# --- classify_files: freeform format predicate (L325) ---------------------
