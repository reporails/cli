"""Tests for core/lint/suppression.py — inline per-line finding suppression."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.file_tags import agent_surface_tables
from reporails_cli.core.lint.suppression import (
    apply_suppressions,
    apply_surface_mutations,
    finding_surface,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import LocalFinding
from reporails_cli.core.platform.rules.registry import load_rules
from reporails_cli.core.platform.runtime.merger import merge_results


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


class TestApplySuppressions:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_suppressed_line_silent_sibling_still_fires(self, project: Path) -> None:
        result = _result(project)
        assert len(result.findings) == 2

        out = apply_suppressions(RunContext(), result, project_root=project)

        # Both directions: the annotated line is gone, the un-annotated sibling stays.
        lines = sorted(f.line for f in out.findings)
        assert lines == [4]
        assert out.stats.total_findings == 1
        assert out.stats.warnings == 1

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_unnamed_rule_on_line_does_not_suppress(self, project: Path) -> None:
        # Directive names CORE:C:0049 only; a different rule on the same line still fires.
        findings = [
            LocalFinding("CLAUDE.md", 2, "warning", "CORE:C:0046", "conflict", source="client_check"),
        ]
        result = merge_results(RunContext(), [], findings, None, project_root=project)
        out = apply_suppressions(RunContext(), result, project_root=project)
        assert len(out.findings) == 1

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_canonical_id_directive_matches_client_check(self, tmp_path: Path) -> None:
        # Author copies the displayed rule ID; the client check reports under it.
        (tmp_path / "CLAUDE.md").write_text(
            "constraint first  <!-- ails-disable-line CORE:E:0003 -->\n", encoding="utf-8"
        )
        findings = [LocalFinding("CLAUDE.md", 1, "warning", "CORE:E:0003", "bold on term", source="client_check")]
        result = merge_results(RunContext(), [], findings, None, project_root=tmp_path)
        out = apply_suppressions(RunContext(), result, project_root=tmp_path)
        assert out.findings == ()

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_check_label_directive_silences_nothing(self, tmp_path: Path) -> None:
        # A directive names the rule id or its slug; the label of the check that raised it is not a name.
        directive = "constraint first  <!-- ails-disable-line format bold -->\n"
        (tmp_path / "CLAUDE.md").write_text(directive, encoding="utf-8")
        findings = [LocalFinding("CLAUDE.md", 1, "warning", "CORE:E:0003", "bold on term", source="client_check")]
        result = merge_results(RunContext(), [], findings, None, project_root=tmp_path)
        assert apply_suppressions(RunContext(), result, project_root=tmp_path).findings == result.findings

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.parametrize("token", ["heading_instruction", "CORE:S:0039", "heading-as-instruction"])
    def test_heading_finding_is_silenced_by_its_token_id_or_slug(self, tmp_path: Path, token: str) -> None:
        (tmp_path / "CLAUDE.md").write_text(
            f"## Never commit secrets  <!-- ails-disable-line {token} -->\n", encoding="utf-8"
        )
        findings = [LocalFinding("CLAUDE.md", 1, "warning", "CORE:S:0039", "heading", source="content_query")]
        result = merge_results(RunContext(), [], findings, None, project_root=tmp_path)
        out = apply_suppressions(RunContext(), result, project_root=tmp_path)
        assert out.findings == ()

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_directive_file_unchanged(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("plain prose\n", encoding="utf-8")
        findings = [LocalFinding("CLAUDE.md", 1, "warning", "CORE:C:0049", "x", source="client_check")]
        result = merge_results(RunContext(), [], findings, None, project_root=tmp_path)
        out = apply_suppressions(RunContext(), result, project_root=tmp_path)
        assert out is result

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_default_alias_is_exact_rule_token(self, project: Path) -> None:
        # Only the rule id, its slug or its short token match.
        result = _result(project)
        out = apply_suppressions(RunContext(), result, project_root=project)
        assert sorted(f.line for f in out.findings) == [4]


class TestBuildIndex:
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


class TestSurfaceMutations:
    """SEAM tests for surface-scoped mutation — a rule's `surface_mutations` drops its findings
    on the declared surface while the rule stays armed everywhere else. Reddens if the filter
    stops dropping memory-surface findings, over-drops off-surface findings, or loses alias
    resolution."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_skill_under_memory_dir_finding_not_suppressed(self, tmp_path: Path) -> None:
        # The end-to-end consequence of the precedence fix: a surface-mutated rule's finding on
        # a skill file under `memory/` survives (it is a skill surface, not memory).
        rules = load_rules(RunContext())
        findings = [LocalFinding("skills/memory/SKILL.md", 1, "warning", "CORE:D:0003", "order", source="server")]
        result = merge_results(RunContext(), [], findings, None, project_root=tmp_path)
        out = apply_surface_mutations(RunContext(), result, rules, tmp_path)
        assert len(out.findings) == 1

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_memory_finding_dropped_offsurface_kept(self, tmp_path: Path) -> None:
        # CORE:D:0003 (instruction-ordering) carries surface_mutations {memory: applies false}.
        rules = load_rules(RunContext())
        findings = [
            LocalFinding("memory/MEMORY.md", 1, "warning", "CORE:D:0003", "order", source="server"),
            LocalFinding("CLAUDE.md", 1, "warning", "CORE:D:0003", "order", source="server"),
        ]
        result = merge_results(RunContext(), [], findings, None, project_root=tmp_path)
        out = apply_surface_mutations(RunContext(), result, rules, tmp_path)
        surviving = {f.file for f in out.findings}
        assert not any(finding_surface(agent_surface_tables(RunContext()), f.file) == "memory" for f in out.findings)
        assert "CLAUDE.md" in surviving  # off-surface finding for the same rule stays armed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_client_check_reaches_mutated_rule(self, tmp_path: Path) -> None:
        # The client-side bold check reports under CORE:E:0003; the mutation must reach it.
        rules = load_rules(RunContext())
        finding = LocalFinding("memory/MEMORY.md", 1, "warning", "CORE:E:0003", "bold on term", source="client_check")
        findings = [finding]
        result = merge_results(RunContext(), [], findings, None, project_root=tmp_path)
        out = apply_surface_mutations(RunContext(), result, rules, tmp_path)
        assert out.findings == ()

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_unmutated_rule_still_fires_on_memory(self, tmp_path: Path) -> None:
        # "memory_frontmatter" (a client-check theory label, no shipped rule covers it)
        # declares no surface_mutations — it must stay armed on the memory surface, so the
        # filter cannot blanket-suppress the memory index.
        rules = load_rules(RunContext())
        findings = [LocalFinding("memory/MEMORY.md", 1, "warning", "memory_frontmatter", "fm", source="client_check")]
        result = merge_results(RunContext(), [], findings, None, project_root=tmp_path)
        out = apply_surface_mutations(RunContext(), result, rules, tmp_path)
        assert len(out.findings) == 1
