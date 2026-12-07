"""The folder-value grammar: a folder name, or a folder path from the project root."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.contract.glob_pattern import escape_glob, glob_matches
from reporails_cli.core.platform.dto.exclusion import FolderValue
from reporails_cli.core.platform.policy.exclusion import parse_folder_value

pytestmark = pytest.mark.module(
    "src/reporails_cli/core/platform/policy/exclusion.py",
    "src/reporails_cli/core/platform/contract/glob_pattern.py",
)

ROOT = Path("/proj/root")
ROOTS = [ROOT]


@pytest.mark.subsys_platform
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
