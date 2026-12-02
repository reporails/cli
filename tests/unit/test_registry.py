"""Unit tests for rule registry: build_rule, inheritance and dependency validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext

MINIMAL_FRONTMATTER = {
    "id": "CORE:S:0001",
    "title": "Test Rule",
    "category": "structure",
    "type": "deterministic",
    "slug": "test-rule",
    "match": {"type": "main"},
}


class TestValidateDependsOn:
    """Test _validate_depends_on cycle detection."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_copilot_load_keeps_dependent_rule_without_warning(self, caplog: pytest.LogCaptureFixture) -> None:
        from reporails_cli.core.platform.rules import registry

        rules_dir = Path(__file__).resolve().parents[2] / "framework" / "rules"
        with caplog.at_level("WARNING"):
            rules = registry.load_rules(RunContext(), rules_paths=[rules_dir], agent="copilot")
        assert "which is not loaded" not in caplog.text
        assert "CORE:S:0026" in rules
        assert "CORE:S:0024" not in rules


class TestSizeRuleSupersession:
    """CODEX:E:0001 supersedes the generic CORE:E:0001 with a hard 32 KiB cap; generic stays a warning."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_codex_supersedes_with_hard_cap(self, tmp_path: Path) -> None:
        from reporails_cli.core.platform.rules.registry import load_rules

        rules = load_rules(RunContext(), project=RunContext().configured_root(tmp_path), agent="codex")
        assert "CORE:E:0001" not in rules  # superseded for codex
        codex = rules["CODEX:E:0001"]
        assert codex.severity.value == "high"  # an actual failure
        maxes = [(c.args or {}).get("max") for c in codex.checks if c.check == "aggregate_byte_size"]
        assert maxes == [32768]  # the codex cap replaces the inherited 102400, not both

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_generic_core_size_rule_is_a_warning(self, tmp_path: Path) -> None:
        from reporails_cli.core.platform.rules.registry import load_rules

        rules = load_rules(RunContext(), project=RunContext().configured_root(tmp_path), agent="claude")
        assert rules["CORE:E:0001"].severity.value == "low"  # demoted tier — renders as info, not error


class TestRuleDependencies:
    """`depends_on` resolves through supersession so the findings of the superseding rule satisfy it."""

    @staticmethod
    def _write(root: Path, folder: str, rule_id: str, extra: str = "") -> None:
        rule_dir = root / folder
        rule_dir.mkdir(parents=True)
        slug = folder.replace("/", "-")
        (rule_dir / "rule.md").write_text(
            f"---\nid: {rule_id}\ntitle: T\ncategory: structure\ntype: deterministic\nslug: {slug}\n"
            f"match:\n  type: main\n{extra}---\nbody\n",
            encoding="utf-8",
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_dependency_on_a_superseded_core_rule_names_the_superseding_agent_rule(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from reporails_cli.core.platform.policy.rule_sets import rule_dependencies
        from reporails_cli.core.platform.rules import registry

        self._write(tmp_path, "core/base", "CORE:S:0901")
        self._write(tmp_path, "core/dependent", "CORE:S:0902", "depends_on: [CORE:S:0901]\n")
        self._write(tmp_path, "claude/base", "CLAUDE:S:0901", "supersedes: CORE:S:0901\n")
        monkeypatch.setattr(RunContext, "rules_root", lambda _self: tmp_path)
        claude = rule_dependencies(registry.load_rules(RunContext(), agent="claude"))
        assert claude == {"CORE:S:0902": frozenset({"CLAUDE:S:0901"})}
        assert rule_dependencies(registry.load_rules(RunContext(), agent="")) == {
            "CORE:S:0902": frozenset({"CORE:S:0901"})
        }


class TestProjectScopeModes:
    """`project_scope` marks a check that judges the project, not one file: `aggregate` or `once`."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_the_shipped_checks_declare_their_mode(self, dev_rules_dir: Path) -> None:
        from reporails_cli.core.platform.rules.registry import load_rules

        rules = load_rules(RunContext(), agent="claude")
        modes = {c.id: c.project_scope for r in rules.values() for c in r.checks if c.project_scope}
        assert modes["CORE.G.0001.check"] == "once"
        assert modes["CORE.E.0001.check"] == "aggregate"
        assert set(modes.values()) == {"aggregate", "once"}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_both_modes_stand_for_the_run_as_a_whole(self, dev_rules_dir: Path) -> None:
        """The once-per-project git check reports on the first matched file, like the aggregate checks."""
        from reporails_cli.core.platform.policy.rule_sets import whole_run_check_ids
        from reporails_cli.core.platform.rules.registry import load_rules

        whole_run = whole_run_check_ids(load_rules(RunContext(), agent="claude"))
        assert "CORE.G.0001.check" in whole_run
        assert "CORE.E.0001.check" in whole_run


class TestScanRulesNonMappingCheck:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_string_check_entry_skips_the_rule_and_names_the_problem(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        from reporails_cli.core.platform.rules.registry import _scan_rules

        slug_dir = tmp_path / "core" / "demo"
        slug_dir.mkdir(parents=True)
        (slug_dir / "rule.md").write_text(
            "---\nid: CORE:S:0999\nslug: demo\ntitle: Demo\ncategory: structure\ntype: mechanical\n---\n"
        )
        (slug_dir / "checks.yml").write_text("checks:\n  - just a string\n")
        with caplog.at_level("WARNING"):
            rules = _scan_rules(tmp_path)
        assert not rules
        assert "check 1 must be a mapping, not a str" in caplog.text
        assert str(slug_dir / "checks.yml") in caplog.text
