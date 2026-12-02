"""Left-out folders are tested through the one path matcher, in every walk and through symlinks."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import (
    no_exclusions,
    parse_run_exclusions,
)
from reporails_cli.core.discovery.plugin_roots import find_plugin_roots
from reporails_cli.core.discovery.walk import walk_markdown
from reporails_cli.core.platform.dto.discovery import RunExclusions


def _tree(root: Path, *rels: str) -> None:
    for rel in rels:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("x\n", encoding="utf-8")


def _walked(root: Path, skip: RunExclusions) -> set[str]:
    return {Path(p).relative_to(root).as_posix() for p in walk_markdown(root, skip)}


def _link(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks cannot be created here")


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_plugin_root_inside_a_folder_left_out_is_not_found(tmp_path: Path) -> None:
    _tree(tmp_path, "docs/pl/plugin.json", "pl2/plugin.json")
    assert find_plugin_roots(tmp_path, "plugin.json", no_exclusions(tmp_path)) == [
        tmp_path / "docs" / "pl",
        tmp_path / "pl2",
    ]
    assert find_plugin_roots(tmp_path, "plugin.json", parse_run_exclusions(tmp_path, ["docs"], ())) == [
        tmp_path / "pl2"
    ]
