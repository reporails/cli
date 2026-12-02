"""Unit tests for rule registry: build_rule, inheritance and dependency validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.models import Category, RuleType
from reporails_cli.core.platform.rules.registry import read_checks_document
from reporails_cli.core.platform.rules.rule_builder import build_rule, load_checks

MINIMAL_FRONTMATTER = {
    "id": "CORE:S:0001",
    "title": "Test Rule",
    "category": "structure",
    "type": "deterministic",
    "slug": "test-rule",
    "match": {"type": "main"},
}


class TestBuildRuleBasic:
    """Test basic build_rule construction."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_minimal_rule(self) -> None:
        rule = build_rule(MINIMAL_FRONTMATTER, Path("test.md"), load_checks(MINIMAL_FRONTMATTER))
        assert rule.id == "CORE:S:0001"
        assert rule.title == "Test Rule"
        assert rule.category == Category.STRUCTURE
        assert rule.type == RuleType.DETERMINISTIC
        assert rule.slug == "test-rule"
        assert rule.match is not None
        assert rule.match.type == "main"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_match_carries_loading_verb_and_link_source_type(self) -> None:
        """A rule's `match:` mapping can target `loading_verb` / `link_source_type` — both are
        declared `FileMatch` fields and compared by `MATCH_PROPERTIES`, but `_parse_match` used
        to omit them from the `FileMatch(...)` kwargs, so a rule author's `loading_verb: read`
        was silently dropped at load and could never match a file."""
        fm = {
            **MINIMAL_FRONTMATTER,
            "match": {"type": "generic", "loading_verb": ["read"], "link_source_type": ["main"]},
        }
        rule = build_rule(fm, Path("test.md"), load_checks(fm))
        assert rule.match is not None
        assert rule.match.loading_verb == ["read"]
        assert rule.match.link_source_type == ["main"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_checks_parsed_new_format(self) -> None:
        fm = {
            **MINIMAL_FRONTMATTER,
            "checks": [
                {"id": "CORE:S:0001:check:0001", "type": "mechanical", "check": "file_exists", "severity": "critical"},
                {"id": "CORE:S:0001:check:0002", "type": "deterministic", "severity": "high", "pattern-regex": "x"},
            ],
        }
        rule = build_rule(fm, Path("test.md"), load_checks(fm))
        assert len(rule.checks) == 2
        assert rule.checks[0].id == "CORE:S:0001:check:0001"
        assert rule.checks[0].type == "mechanical"
        assert rule.checks[0].check == "file_exists"
        # Severity derived from first check's frontmatter entry → rule level
        assert rule.severity.value == "critical"
        assert rule.checks[1].type == "deterministic"
        assert rule.checks[1].check is None

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_mechanical_check_with_args(self) -> None:
        fm = {
            **MINIMAL_FRONTMATTER,
            "type": "mechanical",
            "checks": [
                {
                    "id": "CORE:S:0005:check:0001",
                    "type": "mechanical",
                    "check": "line_count",
                    "args": {"max": 300},
                    "severity": "high",
                },
            ],
        }
        rule = build_rule(fm, Path("test.md"), load_checks(fm))
        assert rule.checks[0].args == {"max": 300}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_supersedes_parsed(self) -> None:
        fm = {
            **MINIMAL_FRONTMATTER,
            "supersedes": "CORE:S:0003",
        }
        rule = build_rule(fm, Path("test.md"), load_checks(fm))
        assert rule.supersedes == "CORE:S:0003"


class TestBuildRuleNewFields:
    """Test inherited and depends_on parsing."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_inherited_parsed(self) -> None:
        fm = {**MINIMAL_FRONTMATTER, "inherited": "CORE:S:0038"}
        rule = build_rule(fm, Path("test.md"), load_checks(fm))
        assert rule.inherited == "CORE:S:0038"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_inherited_none_when_absent(self) -> None:
        rule = build_rule(MINIMAL_FRONTMATTER, Path("test.md"), load_checks(MINIMAL_FRONTMATTER))
        assert rule.inherited is None

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_depends_on_parsed(self) -> None:
        fm = {**MINIMAL_FRONTMATTER, "depends_on": ["CORE:S:0001", "CORE:S:0002"]}
        rule = build_rule(fm, Path("test.md"), load_checks(fm))
        assert rule.depends_on == ["CORE:S:0001", "CORE:S:0002"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_depends_on_empty_when_absent(self) -> None:
        rule = build_rule(MINIMAL_FRONTMATTER, Path("test.md"), load_checks(MINIMAL_FRONTMATTER))
        assert rule.depends_on == []


class TestProjectScopeModes:
    """`project_scope` marks a check that judges the project, not one file: `aggregate` or `once`."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_an_unknown_mode_is_refused(self) -> None:
        from pydantic import ValidationError

        from reporails_cli.core.platform.dto.models import Check

        with pytest.raises(ValidationError):
            Check(id="X.1", type="mechanical", check="git_tracked", project_scope="always")  # type: ignore[arg-type]


class TestReadChecksDocument:
    """`read_checks_document` is the one reader of a `checks.yml`."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_returns_the_top_level_mapping(self, tmp_path: Path) -> None:
        path = tmp_path / "checks.yml"
        path.write_text("checks:\n  - id: a\n", encoding="utf-8")
        assert read_checks_document(path) == {"checks": [{"id": "a"}]}
