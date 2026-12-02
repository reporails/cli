"""Tests for core/lint/suppression.py — inline per-line finding suppression."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.suppression import (
    apply_suppressions,
    build_index,
)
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


class TestBuildIndex:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_directive_in_non_utf8_file_is_indexed(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_bytes(b"caf\xe9 here <!-- ails-disable-line CORE:C:0049 -->\n")
        index = build_index(["CLAUDE.md"], RunContext().home().anchors(tmp_path), RunContext().expand_user)
        assert index == {("CLAUDE.md", 1): {"CORE:C:0049"}}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_directive_line_tracks_import_expansion(self, tmp_path: Path) -> None:
        """Regression: build_index used to key a directive at its import-EXPANDED
        line, but atom/finding line numbers are SOURCE lines (`pipeline.py`
        translates `atom.line` back to source coordinates after tokenizing expanded
        content). With an `@import` above a directive, the expanded
        and source lines diverge, and keying on the expanded line silently missed
        the suppression. The index must key the directive at its own SOURCE line."""
        (tmp_path / "frag.md").write_text("imported line one\nimported line two\n", encoding="utf-8")
        main = tmp_path / "CLAUDE.md"
        # Directive is written on source line 2; @frag.md expands to 2 lines, pushing
        # the same text to expanded line 3 — the index must use the SOURCE line (2).
        main.write_text("@frag.md\nDo the thing.  <!-- ails-disable-line CORE:C:0049 -->\n", encoding="utf-8")

        from reporails_cli.core.mapper.imports import expand_imports

        expanded = expand_imports(main.read_text(encoding="utf-8"), main, main.parent, RunContext().expand_user)
        expanded_line = next(i for i, line in enumerate(expanded.splitlines(), start=1) if "ails-disable-line" in line)
        assert expanded_line != 2, "import expansion did not move the directive off its source line"

        index = build_index(["CLAUDE.md"], RunContext().home().anchors(tmp_path), RunContext().expand_user)

        assert ("CLAUDE.md", 2) in index, f"directive not keyed at its own source line: {index}"
        assert index[("CLAUDE.md", 2)] == {"CORE:C:0049"}
        assert ("CLAUDE.md", expanded_line) not in index, "directive keyed at the expanded line, not the source line"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_directive_after_import_suppresses_finding_end_to_end(self, tmp_path: Path) -> None:
        """End-to-end through the real suppression filter: a finding at the SOURCE
        line (what pipeline.py now always reports) must still be suppressed when an
        `@import` precedes the directive's line."""
        (tmp_path / "frag.md").write_text("imported line one\nimported line two\n", encoding="utf-8")
        main = tmp_path / "CLAUDE.md"
        main.write_text("@frag.md\nDo the thing.  <!-- ails-disable-line CORE:C:0049 -->\n", encoding="utf-8")

        findings = [LocalFinding("CLAUDE.md", 2, "warning", "CORE:C:0049", "ambiguous", source="client_check")]
        result = merge_results(RunContext(), [], findings, None, project_root=tmp_path)
        out = apply_suppressions(RunContext(), result, project_root=tmp_path)
        assert out.findings == ()
