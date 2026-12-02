"""Mutation-closing behavioral tests for registry.py.

Each test reddens when a specific operator mutation is reintroduced into the
source (verified with scripts/mutation_probe.py). Scope is LOCAL registry
behavior: rule loading filters, supersession, dependency validation, cycle
detection, and scan/project disabled-rule merging.
"""

from __future__ import annotations

import os
import sys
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


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0,
    reason="chmod 000 unreadable file requires POSIX non-root",
)
def test_unreadable_rule_md_is_skipped_with_warning(tmp_path, caplog):
    """`ails explain` / `ails rules list` / `ails check` all load rules through `load_rules` ->
    `load_rules_from_path`, which used to read every `rule.md` unguarded — an unreadable file (e.g.
    permission-denied) raised `PermissionError` straight through `load_rules`, crashing every
    command that loads the pack it lives in with a Rich traceback and exit 1, even though the
    CLI's own post-load `explain` guard (`interfaces/cli/main.py`) suggested this case was
    handled. The good sibling rule must still load; only the unreadable one is skipped, and a
    warning names the file (matching the `checks.yml` parse-failure handling)."""
    _write_rule_md(tmp_path, "active/goodrule", "CORE:S:0094")
    bad_dir = _write_rule_md(tmp_path, "active/badrule", "CORE:S:0093")
    bad_md = bad_dir / "rule.md"
    os.chmod(bad_md, 0o000)
    try:
        with caplog.at_level("WARNING"):
            result = reg.load_rules_from_path(RunContext().rules_root(), tmp_path)
    finally:
        os.chmod(bad_md, 0o644)

    assert "CORE:S:0094" in result
    assert "CORE:S:0093" not in result
    assert str(bad_md) in caplog.text


# --- L118: checks.yml pre-parse guard [and -> or] ---
