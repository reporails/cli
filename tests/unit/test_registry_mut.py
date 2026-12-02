"""Mutation-closing behavioral tests for registry.py.

Each test reddens when a specific operator mutation is reintroduced into the
source (verified with scripts/mutation_probe.py). Scope is LOCAL registry
behavior: rule loading filters, supersession, dependency validation, cycle
detection, and scan/project disabled-rule merging.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import Category, Rule, RuleType
from reporails_cli.core.platform.rules import registry as reg


def _rule(rid: str, **over) -> Rule:
    base = {
        "id": rid,
        "title": rid,
        "category": Category.STRUCTURE,
        "type": RuleType.MECHANICAL,
        "slug": rid.lower().replace(":", "-"),
    }
    base.update(over)
    return Rule(**base)


def _write_rule_md(root: Path, subdir: str, rid: str, *, extra_frontmatter: str = "") -> Path:
    """Write a minimal valid rule.md under root/subdir and return the dir."""
    d = root / subdir
    d.mkdir(parents=True, exist_ok=True)
    (d / "rule.md").write_text(
        "---\n"
        f'id: "{rid}"\n'
        f'title: "Rule {rid}"\n'
        "category: structure\n"
        "type: deterministic\n"
        f"slug: {rid.lower().replace(':', '-')}\n"
        "match:\n"
        "  type: main\n"
        f"{extra_frontmatter}"
        "---\n"
        "body\n",
        encoding="utf-8",
    )
    return d


# --- L76: structural_rule_ids filter (MECHANICAL and LOCAL) [and -> or] ---


# --- L246: _apply_supersession guard [or -> and] ---


# --- L284: _validate_depends_on redirects default [or -> and] ---


# --- L289: redirects membership guard [and -> or] ---


# --- L306/L312/L315/L318: _detect_dependency_cycles (acyclic must stay silent) ---


# --- L103: load_rules_from_path skips _deferred rules [or -> and] ---


# --- unreadable rule.md is logged and skipped, not raised ---


# --- L118: checks.yml pre-parse guard [and -> or] ---


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_inline_checks_win_over_checks_yml(tmp_path):
    """When frontmatter already carries checks, checks.yml must NOT override.

    Normal `yml_path is not None and not frontmatter.get("checks")` -> skip
    pre-parse (keep inline). The `and -> or` mutant overwrites the inline
    checks with the checks.yml contents.
    """
    d = _write_rule_md(
        tmp_path,
        "active/myrule",
        "CORE:S:0097",
        extra_frontmatter='checks:\n  - id: "CORE.S.0097.inline"\n    type: deterministic\n    pattern-regex: x\n',
    )
    (d / "checks.yml").write_text(
        "checks:\n"
        '  - id: "CORE.S.0097.fromyml"\n'
        "    type: deterministic\n"
        "    pattern-regex: y\n"
        '  - id: "CORE.S.0097.fromyml2"\n'
        "    type: deterministic\n"
        "    pattern-regex: z\n",
        encoding="utf-8",
    )
    result = reg.load_rules_from_path(RunContext().rules_root(), tmp_path)
    rule = result["CORE:S:0097"]
    assert [c.id for c in rule.checks] == ["CORE.S.0097.inline"]
