"""A file's leading frontmatter block has one owner: where it is, what it holds, and why it does not read."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.mechanical.checks import frontmatter_key
from reporails_cli.core.lint.mechanical.checks_advanced import (
    frontmatter_extra_keys,
    frontmatter_matches_dirname,
    frontmatter_present,
    frontmatter_valid_glob,
    frontmatter_valid_yaml,
)
from reporails_cli.core.lint.memory_checks import _check_frontmatter
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import ClassifiedFile
from tests.unit.run_args import with_run_exclusions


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
def test_one_broken_block_is_reported_by_valid_yaml_alone(tmp_path: Path) -> None:
    files = _write(tmp_path, ".claude/rules/ts.md", "---\npaths: [unclosed\n---\nbody\n")
    assert not frontmatter_valid_yaml(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), files).passed
    assert frontmatter_key(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"key": "paths"}), files).passed
    assert frontmatter_extra_keys(
        RunContext(), tmp_path, with_run_exclusions(tmp_path, {"allowed": ["paths"]}), files
    ).passed
    assert frontmatter_matches_dirname(
        RunContext(), tmp_path, with_run_exclusions(tmp_path, {"field": "name"}), files
    ).passed
    assert frontmatter_valid_glob(
        RunContext(), tmp_path, with_run_exclusions(tmp_path, {"path": ".claude/rules"}), files
    ).passed
    assert frontmatter_present(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), files).passed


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


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_path_filter_with_a_leading_slash_is_read_from_the_project_root(tmp_path: Path) -> None:
    _write(tmp_path, "src/a/b.py", "x = 1\n")
    _write(tmp_path, ".claude/rules/py.md", '---\npaths:\n  - "/src/**/*.py"\n  - "/lib/**/*.py"\n---\nbody\n')
    result = frontmatter_valid_glob(RunContext(), tmp_path, with_run_exclusions(tmp_path, _DEAD_GLOB_ARGS), [])
    assert [msg for _, msg in result.occurrences] == ["Path glob `/lib/**/*.py` matches no file in the project"]
