"""Unit tests for rule registry: build_rule, inheritance and dependency validation."""

from __future__ import annotations

from pathlib import Path



MINIMAL_FRONTMATTER = {
    "id": "CORE:S:0001",
    "title": "Test Rule",
    "category": "structure",
    "type": "deterministic",
    "slug": "test-rule",
    "match": {"type": "main"},
}


class TestRuleDependencies:
    """`depends_on` resolves through supersession so the findings of the superseding rule satisfy it."""

    @staticmethod
    def _write(root: Path, folder: str, rule_id: str, extra: str = "") -> None:
        rule_dir = root / folder
        rule_dir.mkdir(parents=True)
        slug = folder.replace("/", "-")
        (rule_dir / "rule.md").write_text(
            f"---\nid: {rule_id}\ntitle: T\ncategory: structure\ntype: deterministic\nslug: {slug}\n"
            f"match:\n  type: main\n{extra}---\nbody\n",
            encoding="utf-8",
        )
