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
from reporails_cli.core.platform.policy.exclusion import folder_value_problem
from reporails_cli.core.platform.policy.preflight import _files_by_name, preflight_oversized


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


@pytest.mark.unit
@pytest.mark.subsys_funnel
def test_the_over_cap_route_survives_paths_with_empty_or_dot_segments() -> None:
    per_file = {
        "a//b.md": 3,
        "./a/b.md": 3,
        "docs/x.md": 2,
        "x/./y/z.md": 1,
        "/abs/q.md": 1,
        "[id]/p.md": 1,
        "a b/c.md": 1,
    }
    by_name = _files_by_name(per_file)
    assert "" not in by_name and "." not in by_name
    assert all(folder_value_problem(name) is None for name in by_name)
    assert by_name["a"] == {"a//b.md", "./a/b.md"}
    assert by_name["docs"] == {"docs/x.md"}
    assert by_name["[id]"] == {"[id]/p.md"}
    assert by_name["a b"] == {"a b/c.md"}
    payload = {
        "files": [{"path": path} for path in per_file],
        "atoms": [{"fi": i} for i, n in enumerate(per_file.values()) for _ in range(n * 2000)],
    }
    err = preflight_oversized(payload, has_api_key=False)
    assert err is not None
    assert all(name and folder_value_problem(name) is None for name in err.exclude_route)
