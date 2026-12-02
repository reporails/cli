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
from reporails_cli.core.platform.dto.lint import parent_rule_id
from reporails_cli.core.platform.dto.models import Rule
from tests.conftest import rules_from_checks, run_rule_files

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
    def test_nonexistent_yml_path(self, tmp_path: Path) -> None:
        """Non-existent path should be silently skipped."""
        result = compile_rules(rules_from_checks([tmp_path / "does-not-exist.yml"]))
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
    def test_empty_path_includes(self) -> None:
        """Empty path_includes should match everything."""
        assert file_matches_path_filter("anything.txt", ())

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_template_placeholder_skipped(self) -> None:
        """Patterns containing {{ should be skipped."""
        assert not file_matches_path_filter("CLAUDE.md", ("{{instruction_files}}",))


# ===========================================================================
# 5. NEGATIVE PATTERNS (pattern-not-regex)
# ===========================================================================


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
