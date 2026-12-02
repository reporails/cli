"""Unit tests for the mechanical check runner."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.mechanical.checks_absent import _scope_dir_from_glob
from reporails_cli.core.platform.dto.models import ClassifiedFile


def _cf(root: Path, *rel_paths: str, file_type: str = "main") -> list[ClassifiedFile]:
    """Create ClassifiedFile list from relative paths."""
    return [ClassifiedFile(path=root / p, file_type=file_type) for p in rel_paths]


def _cf_mixed(root: Path, *specs: tuple[str, str]) -> list[ClassifiedFile]:
    """Create ClassifiedFile list from (rel_path, file_type) tuples."""
    return [ClassifiedFile(path=root / p, file_type=ft) for p, ft in specs]


# ---------------------------------------------------------------------------
# count_at_most, count_at_least, check_import_targets_exist,
# filename_matches_pattern
# ---------------------------------------------------------------------------


class TestScopeDirFromGlob:
    """Unit tests for _scope_dir_from_glob helper."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_skills_dir_glob(self) -> None:
        assert _scope_dir_from_glob(".claude/skills/**/*.md") == ".claude/skills"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_wildcard_at_start(self) -> None:
        assert _scope_dir_from_glob("**/CLAUDE.md") == ""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_glob(self) -> None:
        assert _scope_dir_from_glob("docs/README.md") == "docs/README.md"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_single_dir(self) -> None:
        assert _scope_dir_from_glob("src/*.py") == "src"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty(self) -> None:
        assert _scope_dir_from_glob("") == ""
