"""The folder-value grammar: a folder name, or a folder path from the project root."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.contract.glob_pattern import escape_glob, glob_matches
from reporails_cli.core.platform.dto.exclusion import FolderValue
from reporails_cli.core.platform.policy.exclusion import parse_folder_value

ROOT = Path("/proj/root")
ROOTS = [ROOT]


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize(
    ("value", "parts", "anchored", "text"),
    [
        ("/docs", ("docs",), True, "./docs"),
        ("./docs", ("docs",), True, "./docs"),
        ("/proj/root/docs", ("docs",), True, "./docs"),
        ("docs/.", ("docs",), True, "./docs"),
        ("app/[id]", ("app", "[id]"), True, "app/[id]"),
        ("[slug]", ("[slug]",), False, "[slug]"),
        ("docs/", ("docs",), False, "docs"),
        ("docs", ("docs",), False, "docs"),
        ("pkg/docs", ("pkg", "docs"), True, "pkg/docs"),
        ("  pkg/docs  ", ("pkg", "docs"), True, "pkg/docs"),
        ("a..b", ("a..b",), False, "a..b"),
        ("...", ("...",), False, "..."),
    ],
)
def test_parse_accepted_values(value: str, parts: tuple[str, ...], anchored: bool, text: str) -> None:
    parsed = parse_folder_value(value, ROOTS)
    assert parsed == FolderValue(parts, anchored)
    assert parsed is not None
    assert parsed.text == text


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_holds_name_matches_any_depth_and_anchored_only_the_prefix() -> None:
    name = FolderValue(("docs",))
    assert name.holds("a/docs/x.md")
    assert name.holds("docs")
    assert not name.holds("a/other/x.md")
    assert not name.holds("a/mydocs/x.md")
    anchored = FolderValue(("pkg", "docs"), True)
    assert anchored.holds("pkg/docs/x.md")
    assert anchored.holds("pkg/docs")
    assert not anchored.holds("a/pkg/docs/x.md")
    assert not anchored.holds("pkg")
    assert not name.holds("")


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize(
    ("parts", "anchored"),
    [((), False), ((), True), (("",), False), (("a", ""), True), (("a", "b"), False)],
)
def test_a_folder_value_it_cannot_honour_is_refused(parts: tuple[str, ...], anchored: bool) -> None:
    with pytest.raises(ValueError):
        FolderValue(parts, anchored)


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_folder_name_or_anchored_path_is_admitted() -> None:
    assert FolderValue(("docs",)).holds("docs")
    assert FolderValue(("a", "b"), True).holds("a/b")


def _glob_form(folder: FolderValue, rel: str) -> bool:
    """The answer `holds` once took from the glob matcher: any depth for a name, from the root for a path."""
    if not rel:
        return False
    glob = "/".join(escape_glob(part) for part in folder.parts)
    if not folder.anchored:
        glob = "**/" + glob
    return glob_matches(rel, glob, anchored=True) or glob_matches(rel, glob + "/**", anchored=True)


_FOLDERS = [
    FolderValue(("docs",)),
    FolderValue(("node_modules",)),
    FolderValue(("[slug]",)),
    FolderValue(("docs",), anchored=True),
    FolderValue(("pkg", "docs"), anchored=True),
    FolderValue(("app", "[id]"), anchored=True),
]
_PATHS = [
    "",
    "docs",
    "docs/",
    "./docs",
    "./docs/a.md",
    "docs/a/b.md",
    "a/docs",
    "a/docs/b.md",
    "a/b/docs/c/d.md",
    "mydocs/a.md",
    "docs2/a.md",
    "a/mydocs",
    "Docs/a.md",
    "DOCS",
    "a/Docs/b.md",
    "pkg",
    "pkg/docs",
    "pkg/docs/",
    "./pkg/docs/a.md",
    "pkg/docs/a/b.md",
    "a/pkg/docs/b.md",
    "pkg/mydocs/a.md",
    "pkg/Docs/a.md",
    "Pkg/docs/a.md",
    "node_modules/x/y.js",
    "a/node_modules",
    "app/[id]/page.md",
    "app/x/page.md",
    "x/[slug]/y.md",
    "[slug]",
    "a//docs/b.md",
    "a/./docs/b.md",
    "/docs/a.md",
]
