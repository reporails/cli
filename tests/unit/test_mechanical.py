"""Unit tests for the mechanical check runner."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.mechanical.checks import (
    _safe_float,
)
from reporails_cli.core.lint.mechanical.checks_absent import _scope_dir_from_glob
from reporails_cli.core.platform.dto.models import ClassifiedFile


def _cf(root: Path, *rel_paths: str, file_type: str = "main") -> list[ClassifiedFile]:
    """Create ClassifiedFile list from relative paths."""
    return [ClassifiedFile(path=root / p, file_type=file_type) for p in rel_paths]


def _cf_mixed(root: Path, *specs: tuple[str, str]) -> list[ClassifiedFile]:
    """Create ClassifiedFile list from (rel_path, file_type) tuples."""
    return [ClassifiedFile(path=root / p, file_type=ft) for p, ft in specs]


class TestSafeFloat:
    """Tests for _safe_float type coercion helper."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_string_number(self) -> None:
        assert _safe_float("100") == 100.0

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_int_value(self) -> None:
        assert _safe_float(42) == 42.0

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_float_value(self) -> None:
        assert _safe_float(3.14) == 3.14

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_invalid_string_returns_default(self) -> None:
        assert _safe_float("invalid") == float("inf")

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_invalid_string_custom_default(self) -> None:
        assert _safe_float("abc", 0.0) == 0.0

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_none_returns_default(self) -> None:
        assert _safe_float(None) == float("inf")

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_none_custom_default(self) -> None:
        assert _safe_float(None, 0.0) == 0.0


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
