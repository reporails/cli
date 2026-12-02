"""A file's leading frontmatter block has one owner: where it is, what it holds, and why it does not read."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.memory_checks import _check_frontmatter
from reporails_cli.core.platform.dto.models import ClassifiedFile


def _cf(root: Path, rel: str) -> list[ClassifiedFile]:
    return [ClassifiedFile(path=root / rel, file_type="rule")]


def _write(root: Path, rel: str, text: str) -> list[ClassifiedFile]:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text, encoding="utf-8")
    return _cf(root, rel)


# -- where the block is -------------------------------------------------------------------------


# -- what it holds ------------------------------------------------------------------------------


# -- the checks read through it -----------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_memory_note_reads_through_the_owner() -> None:
    def kinds(content: str) -> str:
        return " ".join(f.message for f in _check_frontmatter("MEMORY.md", 1, "n.md", content))

    assert "no frontmatter" in kinds("body")
    assert "unclosed" in kinds("---\nname: a\nbody")
    assert "not valid YAML" in kinds("---\nname: [a\n---\n")
    assert "missing frontmatter: description, type" in kinds("---\nname: a\n---\n")
    assert kinds("---\nname: a\ndescription: b\ntype: c\n---\n") == ""


# -- path filter of a glob check ----------------------------------------------------------------


# -- byte-order mark, bytes that are not UTF-8, an unclosed block --------------------------------


_DEAD_GLOB_ARGS = {"path": ".claude/rules", "require_matches": True}
