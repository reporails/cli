"""Mutation-killing tests for core.classify.capability_paths.

Each test reddens when a specific injected operator bug returns (verified by
scripts/mutation_probe.py). See test_capability_paths.py for the plumbing suite.
Targets the pure location-filter helpers the higher-level tests don't reach.
"""

from __future__ import annotations



from reporails_cli.core.platform.dto.models import FileTypeDeclaration


def _decl(scope: str, loading: str = "session_start") -> FileTypeDeclaration:
    return FileTypeDeclaration(
        name="t",
        patterns=("**/CLAUDE.md",),
        required=False,
        properties={"scope": scope, "loading": loading},
    )


# ── location_matches_mode scope/loading gate (L289, L292, L293) ─────


# ── is_loose_leaf_pattern (L305) ────────────────────────────────────


# ── covers out-of-tree path ───────────────────
