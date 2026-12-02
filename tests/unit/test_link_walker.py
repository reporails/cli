"""Unit tests for `walk_markdown_links` reach-only behavior (targets derived from edge set)."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.classify.link_walker import walk_markdown_links

FIXTURE_ROOT = Path(__file__).resolve().parent.parent / "fixtures" / "generic-classification"


def _reached_targets(edges: list) -> set[Path]:
    """Collapse a `list[LinkEdge]` to the set of resolved target paths."""
    return {edge.target for edge in edges}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_walk_markdown_links_finds_inline_md_targets(tmp_path: Path) -> None:
    main = tmp_path / "main.md"
    target = tmp_path / "linked.md"
    main.write_text("Read [the notes](linked.md).\n", encoding="utf-8")
    target.write_text("# notes\n", encoding="utf-8")
    edges = walk_markdown_links({main: "main"}, tmp_path, {main})
    assert _reached_targets(edges) == {target.resolve()}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_walk_markdown_links_finds_backtick_wrapped_link_text(tmp_path: Path) -> None:
    """Regression: a link whose text is backtick-wrapped (`[`name`](path)`) — a
    common form where the link text names a command, skill, or construct — must
    still be walked. Previously code-span stripping ran before link matching and deleted
    the `` `name` `` text, leaving `[](path)` which the link regex could not
    match, so every such link was silently dropped (0 edges on real corpora)."""
    main = tmp_path / "main.md"
    target = tmp_path / "linked.md"
    main.write_text("See [`the notes`](linked.md).\n", encoding="utf-8")
    target.write_text("# notes\n", encoding="utf-8")
    edges = walk_markdown_links({main: "main"}, tmp_path, {main})
    assert _reached_targets(edges) == {target.resolve()}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_walk_markdown_links_skips_out_of_tree(tmp_path: Path) -> None:
    main = tmp_path / "project" / "main.md"
    main.parent.mkdir()
    outside = tmp_path / "outside.md"
    outside.write_text("# outside\n", encoding="utf-8")
    main.write_text("Goes [outside](../outside.md).\n", encoding="utf-8")
    edges = walk_markdown_links({main: "main"}, main.parent, {main})
    assert edges == []


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_walk_markdown_links_handles_cycle(tmp_path: Path) -> None:
    a = tmp_path / "a.md"
    b = tmp_path / "b.md"
    a.write_text("Goes to [b](b.md).\n", encoding="utf-8")
    b.write_text("Goes to [a](a.md).\n", encoding="utf-8")
    edges = walk_markdown_links({a: "main"}, tmp_path, {a})
    # b is reached; a is already-classified so it does not enter the edge set.
    assert _reached_targets(edges) == {b.resolve()}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_walk_markdown_links_skips_already_classified(tmp_path: Path) -> None:
    main = tmp_path / "main.md"
    rule = tmp_path / "rule.md"
    main.write_text("See [rule](rule.md).\n", encoding="utf-8")
    rule.write_text("# rule\n", encoding="utf-8")
    # rule is already-classified; walker must not re-include it.
    edges = walk_markdown_links({main: "main"}, tmp_path, {main, rule})
    assert edges == []
