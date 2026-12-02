"""Folder values with slashes, and the paths imported text is read from."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.discovery.exclusions import (
    covers,
    exclusion_hits,
    parse_run_exclusions,
    record_patterns,
    with_named,
)
from reporails_cli.core.platform.config.run_context import RunContext


def _atom(file_path: Path, imported_from: str) -> SimpleNamespace:
    return SimpleNamespace(
        file_path=str(file_path), imported_from=imported_from, imported_line=3, text="Keep it small."
    )


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_covers_asks_every_folder_from_the_root_down(tmp_path: Path) -> None:
    excl = parse_run_exclusions(tmp_path, ["scratch", "pkg/docs"], ())
    assert covers(excl, tmp_path / "node_modules" / "x" / "a.md")
    assert covers(excl, tmp_path / "a" / "scratch" / "b" / "a.md")
    assert covers(excl, tmp_path / "pkg" / "docs" / "a.md")
    assert not covers(excl, tmp_path / "other" / "pkg" / "docs" / "a.md")
    assert not covers(excl, tmp_path / "pkg" / "keep" / "a.md")
    assert not covers(excl, tmp_path.parent / "node_modules" / "a.md")


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_record_reports_each_folder_in_the_form_it_was_given(tmp_path: Path) -> None:
    excl = parse_run_exclusions(tmp_path, ["./docs", "pkg/docs", "scratch", "scratch/"], ())
    assert record_patterns(excl) == (("./docs", "pkg/docs", "scratch"), ())
    named = with_named(excl, [tmp_path / "pkg" / "docs" / "a.md"])
    assert record_patterns(named, narrowed=True) == (("./docs", "scratch"), ())
    assert record_patterns(named) == (("./docs", "pkg/docs", "scratch"), ())


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_exclusion_hits_count_only_what_the_run_reads_and_name_a_global_file_under_home(tmp_path: Path) -> None:
    glob_home = Path.home() / ".reporails"
    glob_home.mkdir()
    (glob_home / "config.yml").write_text("exclude_dirs: [hub]\nheal_exclude: ['**/CLAUDE.md']\n")
    held = tmp_path / "hub" / "CLAUDE.md"
    found = exclusion_hits(RunContext(), tmp_path, [held])
    assert [(h.setting, h.value, h.config) for h in found[held]] == [("exclude_dirs", "hub", "~/.reporails/config.yml")]
