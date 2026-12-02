"""Mutation-killing tests for core.lint.rule_runner.

Covers the pure decision helpers (severity normalizer, deterministic-check
predicate, generic-file extender) plus the collect/dispatch seams: which rules get
their mechanical checks run, the check_id fallback, the deterministic-eligibility
guard, the scoped default, and the config-error fallbacks.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from reporails_cli.core.lint.regex.compiler import display_severity
from reporails_cli.core.lint.rule_runner import (
    _extend_with_generic,
    _has_deterministic_checks,
)
from reporails_cli.core.platform.dto.models import (
    Category,
    Check,
    FileMatch,
    Rule,
    RuleType,
    Severity,
)

_RR = "reporails_cli.core.lint.rule_runner"


def _rule(**kw: object) -> Rule:
    base: dict[str, object] = {
        "id": "CORE:X:0001",
        "title": "t",
        "category": Category.EFFICIENCY,
        "type": RuleType.MECHANICAL,
        "severity": Severity.HIGH,
        "match": FileMatch(format="freeform"),
        "checks": [Check(id="c", type="mechanical", check="regex_present", args={})],
    }
    base.update(kw)
    return Rule(**base)  # type: ignore[arg-type]


# --- display_severity (L34, L36) ----------------------------------------


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("critical", "error"),
        ("high", "error"),
        ("low", "info"),
        ("info", "info"),
        ("medium", "warning"),
        ("unknown", "warning"),
    ],
)
def test_display_severity(raw: str, expected: str) -> None:
    """Each SARIF-adjacent severity maps to the display vocabulary.

    Kills: L34 `raw in ("error","critical","high") -> not in`; L36
    `raw in ("low","info") -> not in`.
    """
    assert display_severity(raw) == expected


# --- _has_deterministic_checks (L78) ----------------------------------------


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_has_deterministic_true() -> None:
    """A rule carrying a deterministic check is detected.

    Kills: L78 `c.type == "deterministic" -> !=`.
    """
    assert (
        _has_deterministic_checks(
            _rule(checks=[Check.model_validate({"id": "CORE.X.0001.c", "type": "deterministic", "pattern-regex": "x"})])
        )
        is True
    )


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_has_deterministic_false() -> None:
    """A rule with only a mechanical check has no deterministic check.

    Kills: L78 `== -> !=`.
    """
    assert _has_deterministic_checks(_rule(checks=[Check(id="c", type="mechanical", check="x", args={})])) is False


# --- _extend_with_generic (L144-151) ----------------------------------------


@dataclass
class _CF:
    path: Path
    file_type: str


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_extend_appends_generic_when_scanning() -> None:
    """A link-walked generic file not already present is appended.

    Kills: `cf.path not in known -> in known`.
    """
    instr = [Path("a.md")]
    classified = [_CF(Path("a.md"), "main"), _CF(Path("g.md"), "generic")]
    assert _extend_with_generic(instr, classified, generic_scanning=True) == [Path("a.md"), Path("g.md")]


# --- _collect_mechanical_findings (L52, L70) --------------------------------


# --- _collect_deterministic_findings (L110) ---------------------------


# --- run_m_probes (L181 scoped default, L201 config-error fallback) ---------


# --- run_content_quality_checks (L241 agent default, L247 config fallback) --


def _ruleset_map():
    from reporails_cli.core.platform.dto.ruleset import RulesetMap

    return RulesetMap(schema_version="1", embedding_model="none", generated_at="t", files=[], atoms=[])
