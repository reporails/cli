"""A file's `vcs`: what its file type declares, where it sits, and whether git ignores it."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from reporails_cli.core.platform.dto.ports import GitIgnored


def ignored_paths(git_ignored: GitIgnored | None, project_root: Path, paths: Sequence[Path]) -> frozenset[Path]:
    """The `paths` git ignores in the project at `project_root`; none when there is no `git_ignored` to ask."""
    if git_ignored is None or not paths:
        return frozenset()
    return git_ignored.ignored(project_root, paths)


def default_vcs(path: Path, project_root: Path, ignored: frozenset[Path]) -> str:
    """`gitignored` for a file under the project root that is one of the `ignored` paths, `committed` for any
    other file under it, `external` for one outside it (the user home folder included)."""
    if path.is_relative_to(project_root) or path.is_relative_to(project_root.resolve()):
        return "gitignored" if path in ignored else "committed"
    return "external"


def with_default_vcs(
    properties: dict[str, str | list[str]], path: Path, project_root: Path, ignored: frozenset[Path]
) -> dict[str, str | list[str]]:
    """`properties` with `vcs` settled for `path`.

    A declared `gitignored` or `external` stands. A declared `committed` becomes `gitignored` when `path` is one of
    the `ignored` paths. With none declared, where `path` sits decides.
    """
    declared = properties.get("vcs")
    if declared is None:
        return {**properties, "vcs": default_vcs(path, project_root, ignored)}
    if declared == "committed" and path in ignored:
        return {**properties, "vcs": "gitignored"}
    return properties
