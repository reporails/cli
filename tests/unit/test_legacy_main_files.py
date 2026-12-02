"""A cataloged agent's root instruction file (`.windsurfrules`) classifies as `main`."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.file_tags import agent_surface_tables, classify_file
from reporails_cli.core.platform.config.capabilities import legacy_main_files
from reporails_cli.core.platform.config.run_context import RunContext

pytestmark = [pytest.mark.unit, pytest.mark.subsys_classify]


def test_matrix_row_lists_windsurf_rules_file() -> None:
    assert legacy_main_files()["windsurf"] == frozenset({".windsurfrules"})


def test_root_windsurfrules_classifies_as_main(tmp_path: Path) -> None:
    (tmp_path / ".windsurfrules").write_text("rules\n")
    assert classify_file(agent_surface_tables(RunContext()), str(tmp_path / ".windsurfrules"), tmp_path) == "main"


def test_nested_windsurfrules_classifies_as_nested(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / ".windsurfrules").write_text("rules\n")
    assert (
        classify_file(agent_surface_tables(RunContext()), str(tmp_path / "pkg" / ".windsurfrules"), tmp_path)
        == "nested"
    )
