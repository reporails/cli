"""Unit tests for project config loading, package paths, and multi-source rule loading."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext


def _write_global_config(content: str) -> None:
    """Write the isolated home's `~/.reporails/config.yml`."""
    home = Path.home() / ".reporails"
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yml").write_text(content, encoding="utf-8")


# Helper to create a minimal rule.md file with frontmatter (new coordinate format)
RULE_MD_TEMPLATE = """\
---
id: "{rule_id}"
title: {title}
category: structure
type: deterministic
level: L2
slug: {slug}
targets: '{{{{instruction_files}}}}'
backed_by:
  - anthropic-docs
---

# {title}

Test rule content.
"""


def _create_rule(directory: Path, rule_id: str, title: str) -> None:
    """Create a minimal rule.md file in a slug directory."""
    slug = title.lower().replace(" ", "-")
    rule_dir = directory / slug
    rule_dir.mkdir(parents=True, exist_ok=True)
    (rule_dir / "rule.md").write_text(RULE_MD_TEMPLATE.format(rule_id=rule_id, title=title, slug=slug))


class TestLoadRulesWithPackages:
    """Test load_rules with project packages and disabled rules."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_additional_path_overrides_framework(self, tmp_path: Path) -> None:
        from reporails_cli.core.platform.rules.registry import load_rules

        # Create framework rules dir
        rules_dir = tmp_path / "rules"
        core_dir = rules_dir / "core" / "structure"
        _create_rule(core_dir, "CORE:S:0001", "Framework S1")

        # Create custom package with rule that overrides CORE:S:0001
        pkg_dir = tmp_path / "custom"
        _create_rule(pkg_dir, "CORE:S:0001", "Custom S1")

        # Also need sources.yml for tier derivation
        docs_dir = rules_dir / "docs"
        docs_dir.mkdir(parents=True)
        (docs_dir / "sources.yml").write_text("general:\n  - id: anthropic-docs\n    weight: 1.0\n")

        # Additional paths override primary framework rules
        rules = load_rules(
            RunContext(),
            rules_paths=[rules_dir, pkg_dir],
        )
        assert "CORE:S:0001" in rules
        assert rules["CORE:S:0001"].title == "Custom S1"

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_no_project_root_backward_compat(self, tmp_path: Path) -> None:
        from reporails_cli.core.platform.rules.registry import load_rules

        rules_dir = tmp_path / "rules"
        core_dir = rules_dir / "core" / "structure"
        _create_rule(core_dir, "CORE:S:0001", "Size Limits")

        docs_dir = rules_dir / "docs"
        docs_dir.mkdir(parents=True)
        (docs_dir / "sources.yml").write_text("general:\n  - id: anthropic-docs\n    weight: 1.0\n")

        # No project_root — backward compatible
        rules = load_rules(RunContext(), rules_paths=[rules_dir])
        assert "CORE:S:0001" in rules


class TestLoadRulesRulePackages:
    """`packages:` in a config loads that package's rules after the bundled ones."""

    @staticmethod
    def _framework(tmp_path: Path) -> Path:
        rules_dir = tmp_path / "rules"
        _create_rule(rules_dir / "core" / "structure", "CORE:S:0001", "Bundled S1")
        docs_dir = rules_dir / "docs"
        docs_dir.mkdir(parents=True)
        (docs_dir / "sources.yml").write_text("general:\n  - id: anthropic-docs\n    weight: 1.0\n")
        return rules_dir

    @staticmethod
    def _project(tmp_path: Path, config: str) -> Path:
        project = tmp_path / "project"
        (project / ".ails").mkdir(parents=True)
        (project / ".ails" / "config.yml").write_text(config)
        return project


class TestPackageRuleBehaviour:
    """A package rule is a first-class rule: own ID prefix, fresh reads, `depends_on` honoured."""

    @staticmethod
    def _project(tmp_path: Path) -> Path:
        project = tmp_path / "project"
        (project / ".ails").mkdir(parents=True)
        (project / ".ails" / "config.yml").write_text("packages:\n  - mypack\n")
        return project

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_another_known_agents_package_rule_is_dropped(self, tmp_path: Path) -> None:
        from reporails_cli.core.platform.rules.registry import load_rules

        project = self._project(tmp_path)
        _create_rule(project / ".ails" / "packages" / "mypack", "CODEX:S:0999", "Codex Pack")
        assert "CODEX:S:0999" not in load_rules(
            RunContext(), project=RunContext().configured_root(project), agent="claude"
        )
        assert "CODEX:S:0999" in load_rules(RunContext(), project=RunContext().configured_root(project), agent="codex")


class TestExplainIgnoresProjectDisabledRules:
    """`explain` describes a rule even when the project disables it: disabling stops processing, not lookup."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_cli_explain_shows_disabled_rule(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        from reporails_cli.interfaces.cli.main import app

        project = tmp_path / "project"
        (project / ".ails").mkdir(parents=True)
        (project / ".ails" / "config.yml").write_text("disabled_rules:\n  - CORE:C:0037\n")
        monkeypatch.chdir(project)

        result = CliRunner().invoke(app, ["explain", "CORE:C:0037"])

        assert result.exit_code == 0
        assert "CORE:C:0037" in result.stdout

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_mcp_explain_shows_disabled_rule(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from reporails_cli.interfaces.mcp.rule_tools import explain_tool

        project = tmp_path / "project"
        (project / ".ails").mkdir(parents=True)
        (project / ".ails" / "config.yml").write_text("disabled_rules:\n  - CORE:C:0037\n")
        monkeypatch.chdir(project)

        result = explain_tool(RunContext(), "CORE:C:0037")

        assert not (isinstance(result, dict) and "error" in result)
        assert "CORE:C:0037" in str(result)
