"""A file matched through a config scope carries that scope's `vcs`; a file with none gets it from where it sits."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from reporails_cli.core.classify.generic_type import make_generic_classified
from reporails_cli.core.platform.dto.classify import LinkEdge


def _edge(source: Path, target: Path, verb: str) -> LinkEdge:
    return LinkEdge(target=target, source=source, source_type="main", depth=1, verb=verb)


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.parametrize("verb", ["imported", "read"])
def test_link_reached_file_in_the_project_is_committed(tmp_path: Path, verb: str) -> None:
    target = tmp_path / "docs" / "a.md"
    cf = make_generic_classified(target, [_edge(tmp_path / "CLAUDE.md", target, verb)], tmp_path, frozenset())

    assert cf.properties["vcs"] == "committed"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_link_reached_file_in_the_home_folder_is_external(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    project = tmp_path / "project"
    project.mkdir()
    target = tmp_path / "home" / "notes" / "a.md"
    cf = make_generic_classified(target, [_edge(project / "CLAUDE.md", target, "imported")], project, frozenset())

    assert cf.properties["vcs"] == "external"


class _Ignores:
    """A `GitIgnored` that lists the files it is built with."""

    def __init__(self, *ignored: Path) -> None:
        self._ignored = frozenset(ignored)

    def __call__(self, root: Path, paths: Sequence[Path]) -> frozenset[Path]:
        return self._ignored & set(paths)


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_link_reached_file_git_ignores_is_gitignored(tmp_path: Path) -> None:
    target = tmp_path / "docs" / "a.md"
    cf = make_generic_classified(
        target, [_edge(tmp_path / "CLAUDE.md", target, "imported")], tmp_path, frozenset({target})
    )

    assert cf.properties["vcs"] == "gitignored"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_file_outside_the_project_stays_external_even_when_listed_as_ignored(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    target = tmp_path / "elsewhere" / "a.md"
    cf = make_generic_classified(
        target, [_edge(project / "CLAUDE.md", target, "imported")], project, frozenset({target})
    )

    assert cf.properties["vcs"] == "external"
