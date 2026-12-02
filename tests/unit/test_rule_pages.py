"""Unit tests for `core/lint/rule_pages.py`: a rule page's sections are read from its markdown parse."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.rule_pages import (
    load_rule_description,
    load_rule_examples,
)
from reporails_cli.core.platform.dto.models import Category, Rule, RuleType, Severity


def _rule(md_path: Path | None) -> Rule:
    return Rule(
        id="TEST:S:0001",
        title="TEST:S:0001",
        slug="test-s-0001",
        category=Category.STRUCTURE,
        type=RuleType.MECHANICAL,
        severity=Severity.HIGH,
        md_path=md_path,
    )


def _page(tmp_path: Path, text: str) -> Rule:
    md = tmp_path / "rule.md"
    md.write_text(text, encoding="utf-8")
    return _rule(md)


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_load_rule_examples_no_path() -> None:
    assert load_rule_examples(None) == {"pass": None, "fail": None}


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_description_none_without_frontmatter(tmp_path: Path) -> None:
    assert load_rule_description(_page(tmp_path, "# Title\n\nBody.\n").md_path) is None
