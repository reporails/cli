"""Adversarial tests for the Python regex engine.

Targets compiler, runner, and template resolution with edge cases
designed to find bugs, crashes, and performance issues.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from reporails_cli.core.lint.regex.compiler import compile_rules
from reporails_cli.core.lint.regex.expect import file_matches_path_filter
from reporails_cli.core.lint.regex.matching import find_line_number, match_check
from reporails_cli.core.platform.contract.rule_pattern import compile_rule_pattern
from reporails_cli.core.platform.dto.lint import CompiledCheck, parent_rule_id
from reporails_cli.core.platform.dto.models import Rule
from reporails_cli.core.platform.utils.utils import strip_frontmatter
from tests.conftest import rules_from_checks, run_rule_files


class TestLineAndFrontmatterEdges:
    """Edge behaviors that mutation showed were uncovered: the 1-based line number
    and the unterminated-frontmatter path. Each kills a mutant that had survived.
    """

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_line_number_is_one_based(self) -> None:
        import re as _re

        content = "line0\nline1\nTARGET here"
        m = _re.search("TARGET", content)
        assert m is not None
        assert find_line_number(content, m) == 3  # kills the off-by-one `+ 1 -> - 1`

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_unterminated_frontmatter_is_left_intact(self) -> None:
        content = "---\nkey: val\nno closing fence here"
        # No `\n---` close → returns content unchanged; kills `end == -1 -> != -1`.
        assert strip_frontmatter(content) == content


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_rule(tmp_path: Path, rule_data: dict[str, Any], name: str = "rule.yml") -> Path:
    """Write a YAML rule file and return its path."""
    p = tmp_path / name
    p.write_text(yaml.dump(rule_data, default_flow_style=False))
    return p


def _write_target(tmp_path: Path, content: str, name: str = "CLAUDE.md") -> Path:
    """Write a target file and return its path."""
    p = tmp_path / name
    p.write_text(content)
    return p


def _sarif_results(sarif: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract results from SARIF output."""
    results: list[dict[str, Any]] = []
    for run in sarif.get("runs", []):
        results.extend(run.get("results", []))
    return results


def _sarif_rule_ids(sarif: dict[str, Any]) -> list[str]:
    """Extract rule IDs from SARIF results."""
    return [r["ruleId"] for r in _sarif_results(sarif)]


# ===========================================================================
# 1. COMPILER EDGE CASES
# ===========================================================================


class TestCompilerEdgeCases:
    """Test compiler resilience against malformed and degenerate inputs."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty_yaml_file(self, tmp_path: Path) -> None:
        """Empty YAML file should produce no checks, no errors."""
        p = tmp_path / "empty.yml"
        p.write_text("")
        result = compile_rules(rules_from_checks([p]))
        assert result.checks == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_yaml_with_no_rules_key(self, tmp_path: Path) -> None:
        """YAML without 'rules' key should be silently skipped."""
        p = _write_rule(tmp_path, {"metadata": {"version": "1.0"}})
        result = compile_rules(rules_from_checks([p]))
        assert result.checks == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_yaml_with_empty_rules_list(self, tmp_path: Path) -> None:
        """YAML with empty rules list should produce no checks."""
        p = _write_rule(tmp_path, {"checks": []})
        result = compile_rules(rules_from_checks([p]))
        assert result.checks == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_nonexistent_yml_path(self, tmp_path: Path) -> None:
        """Non-existent path should be silently skipped."""
        result = compile_rules(rules_from_checks([tmp_path / "does-not-exist.yml"]))
        assert result.checks == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_binary_yml_file(self, tmp_path: Path) -> None:
        """Binary file disguised as .yml should be handled gracefully."""
        p = tmp_path / "binary.yml"
        p.write_bytes(b"\x00\x01\x02\xff\xfe" * 100)
        result = compile_rules(rules_from_checks([p]))
        assert result.checks == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_yaml_bomb(self, tmp_path: Path) -> None:
        """YAML with deeply nested anchors/aliases (billion laughs variant).

        yaml.safe_load should handle this safely.
        """
        content = "a: &a\n  b: &b\n    c: &c\n      d: test\nchecks: []\n"
        p = tmp_path / "nested.yml"
        p.write_text(content)
        result = compile_rules(rules_from_checks([p]))
        assert result.checks == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_severity_normalization(self, tmp_path: Path) -> None:
        """Various severity values should normalize correctly."""
        rules: list[dict[str, Any]] = [
            {"id": f"SEV-{i}", "pattern-regex": f"test{i}", "severity": sev, "message": "x"}
            for i, sev in enumerate(["critical", "high", "medium", "low", "info"])
        ]
        p = _write_rule(tmp_path, {"checks": rules})
        result = compile_rules(rules_from_checks([p]))
        severities = {c.id: c.severity for c in result.checks}
        assert severities == {
            "SEV-0": "error",  # critical
            "SEV-1": "error",  # high
            "SEV-2": "warning",  # medium
            "SEV-3": "info",  # low
            "SEV-4": "info",  # info
        }

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_multiple_yml_files(self, tmp_path: Path) -> None:
        """Multiple YAML files should merge checks."""
        p1 = _write_rule(
            tmp_path,
            {"checks": [{"id": "R1", "pattern-regex": "a", "message": "x"}]},
            "r1.yml",
        )
        p2 = _write_rule(
            tmp_path,
            {"checks": [{"id": "R2", "pattern-regex": "b", "message": "y"}]},
            "r2.yml",
        )
        result = compile_rules(rules_from_checks([p1, p2]))
        ids = {c.id for c in result.checks}
        assert ids == {"R1", "R2"}


# ===========================================================================
# 2. RUNNER MATCHING LOGIC
# ===========================================================================


class TestMatchCheck:
    """Test match_check with edge cases in matching logic."""

    @staticmethod
    def _make_check(
        patterns: list[str] | None = None,
        negative: list[str] | None = None,
        either: list[str] | None = None,
    ) -> CompiledCheck:
        return CompiledCheck(
            id="test",
            rule_id="T:S:0001",
            message="test",
            severity="warning",
            patterns=tuple(compile_rule_pattern(p) for p in (patterns or [])),
            negative_patterns=tuple(compile_rule_pattern(p) for p in (negative or [])),
            either_patterns=tuple(compile_rule_pattern(p) for p in (either or [])),
            path_includes=(),
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_single_pattern_match(self) -> None:
        check = self._make_check(patterns=["hello"])
        assert match_check(check, "hello world") != []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_single_pattern_no_match(self) -> None:
        check = self._make_check(patterns=["hello"])
        assert match_check(check, "goodbye world") == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_and_all_match(self) -> None:
        """All patterns must match (AND logic)."""
        check = self._make_check(patterns=["hello", "world"])
        assert match_check(check, "hello world") != []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_and_partial_match(self) -> None:
        """If only some AND patterns match, result should be empty."""
        check = self._make_check(patterns=["hello", "missing"])
        assert match_check(check, "hello world") == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_negative_blocks_match(self) -> None:
        """Negative pattern should block a positive match."""
        check = self._make_check(patterns=["hello"], negative=["world"])
        assert match_check(check, "hello world") == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_negative_allows_when_absent(self) -> None:
        """No negative match → positive match goes through."""
        check = self._make_check(patterns=["hello"], negative=["missing"])
        assert match_check(check, "hello world") != []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_either_any_match(self) -> None:
        """Any pattern in either list should match (OR logic)."""
        check = self._make_check(either=["hello", "goodbye"])
        assert match_check(check, "goodbye world") != []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_either_none_match(self) -> None:
        check = self._make_check(either=["missing", "absent"])
        assert match_check(check, "hello world") == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_either_returns_all_matching(self) -> None:
        """either returns all matching patterns (not just first)."""
        check = self._make_check(either=["hello", "world"])
        matches = match_check(check, "hello world")
        assert len(matches) == 2

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_either_returns_only_matching(self) -> None:
        """either should only return patterns that actually match."""
        check = self._make_check(either=["hello", "missing"])
        matches = match_check(check, "hello world")
        assert len(matches) == 1
        assert matches[0].group(0) == "hello"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty_content(self) -> None:
        """Empty string should not match any pattern."""
        check = self._make_check(patterns=["something"])
        assert match_check(check, "") == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty_pattern_matches_everything(self) -> None:
        """Empty regex matches everything (this is valid Python re behavior)."""
        check = self._make_check(patterns=[""])
        assert match_check(check, "anything") != []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_negative_only_no_positive(self) -> None:
        """patterns=() with negatives only: positive loop returns [],
        so overall returns [] regardless of negative.

        This is the 'negative-only' edge case from the compiler test.
        The match_check function returns [] because the positive patterns
        loop processes zero patterns and returns the empty matches list.
        """
        check = self._make_check(negative=["secret"])
        matches = match_check(check, "no secrets here")
        # Empty patterns list → returns empty matches list (line 106-110)
        # The loop iterates over 0 patterns → matches stays []
        assert matches == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_multiline_dotall_behavior(self) -> None:
        """Patterns should match across lines (DOTALL flag)."""
        check = self._make_check(patterns=["hello.*world"])
        content = "hello\nworld"
        assert match_check(check, content) != []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_multiline_caret_anchor(self) -> None:
        """^ should match at start of each line (MULTILINE flag)."""
        check = self._make_check(patterns=["^## Section"])
        content = "intro\n## Section\ndetail"
        assert match_check(check, content) != []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_unicode_content(self) -> None:
        """Unicode content should be handled correctly."""
        check = self._make_check(patterns=["(?i)résumé"])
        assert match_check(check, "My Résumé") != []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_unicode_dash_character_class(self) -> None:
        """Character class with Unicode dashes (em-dash, en-dash) should work.

        This mirrors CORE.C.0012 pattern.
        """
        check = self._make_check(patterns=["[A-Z]{2,}\\s*[=:\u2014\u2013-]"])
        assert match_check(check, "API: value") != []
        assert match_check(check, "API\u2014value") != []
        assert match_check(check, "API\u2013value") != []
        assert match_check(check, "api: value") == []  # lowercase


# ===========================================================================
# 3. RUNNER SARIF OUTPUT
# ===========================================================================


class TestRunValidation:
    """Test the SARIF output shape and correctness."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty_target_directory(self, tmp_path: Path) -> None:
        """Directory with no .md files should produce empty results."""
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir(parents=True)
        rule_yml = _write_rule(
            rules_dir,
            {"checks": [{"id": "X", "pattern-regex": "anything", "message": "x"}]},
            "rule.yml",
        )
        target = tmp_path / "project"
        target.mkdir()

        sarif = run_rule_files([rule_yml], target)
        assert _sarif_results(sarif) == []


# ===========================================================================
# 4. PATH FILTERING
# ===========================================================================


class TestPathFiltering:
    """Test path include filter edge cases."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_glob_star_star_slash_star_md(self) -> None:
        """**/*.md should match any .md file."""
        assert file_matches_path_filter("docs/README.md", ("**/*.md",))
        assert file_matches_path_filter("CLAUDE.md", ("**/*.md",))
        assert file_matches_path_filter("deep/nested/file.md", ("**/*.md",))
        assert not file_matches_path_filter("file.txt", ("**/*.md",))

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_exact_filename(self) -> None:
        """Exact filename match."""
        assert file_matches_path_filter("CLAUDE.md", ("CLAUDE.md",))
        assert not file_matches_path_filter("OTHER.md", ("CLAUDE.md",))

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty_path_includes(self) -> None:
        """Empty path_includes should match everything."""
        assert file_matches_path_filter("anything.txt", ())

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_template_placeholder_skipped(self) -> None:
        """Patterns containing {{ should be skipped."""
        assert not file_matches_path_filter("CLAUDE.md", ("{{instruction_files}}",))

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_dotslash_prefix_stripped(self) -> None:
        """./prefix should be stripped from file paths."""
        assert file_matches_path_filter("./CLAUDE.md", ("CLAUDE.md",))


# ===========================================================================
# 5. NEGATIVE PATTERNS (pattern-not-regex)
# ===========================================================================


class TestNegativePatterns:
    """Test the pattern-not-regex operator — zero framework rules use this."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_negative_only_never_fires(self, tmp_path: Path) -> None:
        """patterns block with ONLY negative patterns never produces matches.

        This is a semantic edge case — no positive patterns means the
        positive match loop returns empty list, so rule never fires.
        """
        rule_yml = _write_rule(
            tmp_path,
            {
                "checks": [
                    {
                        "id": "NEG-ONLY",
                        "patterns": [{"pattern-not-regex": "(?i)good"}],
                        "message": "should fire when 'good' absent",
                    }
                ]
            },
        )
        _write_target(tmp_path, "this has no positive word\n")
        results = _sarif_results(run_rule_files([rule_yml], tmp_path))
        # Bug or design choice? No positive patterns → never matches.
        assert results == []


# ===========================================================================
# 6. PERFORMANCE / BACKTRACKING
# ===========================================================================


# ===========================================================================
# 7. INTEGRATION: FULL PIPELINE EDGE CASES
# ===========================================================================


class TestChecksARuleRuns:
    """`checks_run` is the one decider of which checks a rule runs, for `ails check` and `ails test`."""

    @staticmethod
    def _merged_child() -> Rule:
        """`CLAUDE:S:0005` as the registry builds it: the superseded `CORE:S:0027` checks first, then its own."""
        from reporails_cli.core.platform.dto.models import Category, Check, RuleType

        checks = [
            Check.model_validate(
                {"id": "CORE.S.0027.has-hooks-key", "type": "deterministic", "pattern-regex": '"hooks"'}
            ),
            Check.model_validate({"id": "CORE.S.0027.file", "type": "mechanical", "check": "file_exists"}),
            Check.model_validate({"id": "CLAUDE.S.0005.valid", "type": "deterministic", "pattern-regex": "x"}),
        ]
        return Rule(
            id="CLAUDE:S:0005",
            title="t",
            category=Category.STRUCTURE,
            type=RuleType.DETERMINISTIC,
            supersedes="CORE:S:0027",
            checks=checks,
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_deterministic_check_of_the_parent_runs_under_the_child_with_the_childs_id(self) -> None:
        from reporails_cli.core.lint.regex.compiler import checks_run

        child = self._merged_child()

        assert [c.id for c in checks_run(child.id, child.checks, parent_rule_id(child))] == [
            "CORE.S.0027.has-hooks-key",
            "CORE.S.0027.file",
            "CLAUDE.S.0005.valid",
        ]
        assert [(c.rule_id, c.id) for c in compile_rules([child]).checks] == [
            ("CLAUDE:S:0005", "CORE.S.0027.has-hooks-key"),
            ("CLAUDE:S:0005", "CLAUDE.S.0005.valid"),
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_check_carried_by_two_rules_keeps_each_rules_result(self, tmp_path: Path) -> None:
        """One carried check id compiled under two child rules is judged per rule, never merged."""
        from reporails_cli.core.lint.regex.expect import emit_expect_findings
        from reporails_cli.core.platform.dto.models import Category, Check, RuleType

        carried = Check.model_validate(
            {
                "id": "CORE.S.0027.has-hooks-key",
                "type": "deterministic",
                "pattern-regex": '"hooks"',
                "expect": "present",
            }
        )
        rules = [
            Rule(
                id=f"{agent}:S:0001",
                title="t",
                category=Category.STRUCTURE,
                type=RuleType.DETERMINISTIC,
                supersedes="CORE:S:0027",
                checks=[carried],
            )
            for agent in ("A", "B")
        ]
        (tmp_path / "a.json").write_text("{}", encoding="utf-8")
        compiled = compile_rules(rules).checks
        a_only = {(compiled[0].key, "a.json")}  # only rule A's copy of the check matched the file

        findings = emit_expect_findings(compiled, a_only, {}, ["a.json"], scan_root=tmp_path)

        assert [(f.rule, f.check_id) for f in findings] == [("B:S:0001", "CORE.S.0027.has-hooks-key")]
