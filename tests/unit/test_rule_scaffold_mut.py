"""Mutation-killing tests for core.lint.rule_scaffold.

Each test reddens when a specific injected operator bug returns (verified by
scripts/mutation_probe.py). See test_harness.py for the broader behavioral suite.
"""

from __future__ import annotations



from reporails_cli.core.platform.dto.models import Check


def _c(d: dict) -> Check:
    """Wrap a scaffold-test check dict as a Check (id is required but unused by scaffolding)."""
    return Check.model_validate({"id": "CORE.S.0001.check", **d})


# ── git_marker: `and` guard (L95) ────────────────────────────────────


# ── _scaffold_file: exist_ok on an existing parent (L116) ────────────


# ── _scaffold_glob_count: exist_ok on an existing parent (L134) ──────


# ── _scaffold_file_removal: recursive glob (L180) ────────────────────


# ── _scaffold_filename_mismatch fallback (L263, L264) ────────────────


# ── _scaffold_file_present: parents for a nested forbidden file (L294) ─
