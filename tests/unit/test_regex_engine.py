"""Adversarial tests for the Python regex engine.

Targets compiler, runner, and template resolution with edge cases
designed to find bugs, crashes, and performance issues.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from reporails_cli.core.platform.contract.rule_pattern import compile_rule_pattern
from reporails_cli.core.platform.dto.lint import CompiledCheck
from reporails_cli.core.platform.dto.models import Rule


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


# ===========================================================================
# 3. RUNNER SARIF OUTPUT
# ===========================================================================


# ===========================================================================
# 4. PATH FILTERING
# ===========================================================================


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
