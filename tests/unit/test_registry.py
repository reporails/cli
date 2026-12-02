"""Unit tests for rule registry: build_rule, inheritance and dependency validation."""

from __future__ import annotations

import pytest

MINIMAL_FRONTMATTER = {
    "id": "CORE:S:0001",
    "title": "Test Rule",
    "category": "structure",
    "type": "deterministic",
    "slug": "test-rule",
    "match": {"type": "main"},
}


class TestProjectScopeModes:
    """`project_scope` marks a check that judges the project, not one file: `aggregate` or `once`."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_an_unknown_mode_is_refused(self) -> None:
        from pydantic import ValidationError

        from reporails_cli.core.platform.dto.models import Check

        with pytest.raises(ValidationError):
            Check(id="X.1", type="mechanical", check="git_tracked", project_scope="always")  # type: ignore[arg-type]
