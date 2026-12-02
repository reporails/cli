"""Tests for core/lint/suppression.py — inline per-line finding suppression."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import LocalFinding
from reporails_cli.core.platform.runtime.merger import merge_results
from reporails_cli.core.platform.utils.directives import parse_directives


class TestParseDirectives:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.parametrize("separator", ["\u2028", "\x0c", "\x85", "\x1e"])
    def test_lines_are_counted_at_newlines_only(self, separator: str) -> None:
        text = f"Intro{separator}still line one.\nDo the thing.  <!-- ails-disable-line CORE:C:0049 -->\n"
        assert parse_directives(text) == {2: {"CORE:C:0049"}}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_same_line_html_comment(self) -> None:
        text = "Do the thing.  <!-- ails-disable-line CORE:C:0049 -->\n"
        assert parse_directives(text) == {1: {"CORE:C:0049"}}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_multiple_rules_space_and_comma(self) -> None:
        text = "x\ny  <!-- ails-disable-line CORE:C:0049, CORE:C:0046 -->\n"
        assert parse_directives(text) == {2: {"CORE:C:0049", "CORE:C:0046"}}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_slug_token_accepted(self) -> None:
        text = "y  <!-- ails-disable-line italic-constraints -->\n"
        assert parse_directives(text) == {1: {"italic-constraints"}}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_bare_directive_names_nothing(self) -> None:
        # No rule named → targeted-only contract: suppress nothing.
        assert parse_directives("y  <!-- ails-disable-line -->\n") == {}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_directive(self) -> None:
        assert parse_directives("just prose\nmore prose\n") == {}


@pytest.fixture
def project(tmp_path: Path) -> Path:
    # Line 2: directive for CORE:C:0049. Line 4: same rule, no directive.
    (tmp_path / "CLAUDE.md").write_text(
        "# Title\nDescribe behavior.  <!-- ails-disable-line CORE:C:0049 -->\nspacer\nAnother ambiguous instruction.\n",
        encoding="utf-8",
    )
    return tmp_path


def _result(project: Path):
    findings = [
        LocalFinding("CLAUDE.md", 2, "warning", "CORE:C:0049", "ambiguous", source="client_check"),
        LocalFinding("CLAUDE.md", 4, "warning", "CORE:C:0049", "ambiguous", source="client_check"),
    ]
    return merge_results(RunContext(), [], findings, None, project_root=project)
