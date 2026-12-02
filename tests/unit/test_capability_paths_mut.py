"""Mutation-killing tests for core.classify.capability_paths.

Each test reddens when a specific injected operator bug returns (verified by
scripts/mutation_probe.py). See test_capability_paths.py for the plumbing suite.
Targets the pure location-filter helpers the higher-level tests don't reach.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import covers, parse_run_exclusions
from reporails_cli.core.platform.dto.models import FileTypeDeclaration
from reporails_cli.core.platform.utils.utils import is_loose_leaf_pattern


def _decl(scope: str, loading: str = "session_start") -> FileTypeDeclaration:
    return FileTypeDeclaration(
        name="t",
        patterns=("**/CLAUDE.md",),
        required=False,
        properties={"scope": scope, "loading": loading},
    )


# ── location_matches_mode scope/loading gate (L289, L292, L293) ─────


# ── is_loose_leaf_pattern (L305) ────────────────────────────────────


class TestLooseLeafPattern:
    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_pathed_pattern_is_not_loose_leaf(self) -> None:
        # A pattern with a directory separator is anchored, not loose-leaf.
        # Kills L305 `and -> or`: `or` returns True because "**" is absent even
        # though "/" is present.
        assert is_loose_leaf_pattern("dir/foo.md") is False
        # Anchoring the positive side keeps the contract honest.
        assert is_loose_leaf_pattern("CLAUDE.md") is True


# ── covers out-of-tree path ───────────────────


class TestUnderExcludedDir:
    @pytest.mark.unit
    @pytest.mark.subsys_classify
    def test_path_outside_project_root_is_not_excluded(self, tmp_path: Path) -> None:
        # A path outside the root can't be relativized and must report "not excluded".
        outside = Path("/totally/unrelated/elsewhere/file.md")
        assert covers(parse_run_exclusions(tmp_path, ["node_modules"], ()), outside) is False
