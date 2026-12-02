"""Unit tests for agent config loading, excludes, and overrides."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from reporails_cli.core.discovery.agents import (
    _disambiguate_codex_generic,
    get_known_agents,
)
from reporails_cli.core.platform.config.config import agent_config_at
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.discovery import DetectedAgent
from reporails_cli.core.platform.dto.models import Category, Check, Rule, RuleType, Severity
from reporails_cli.core.platform.rules.registry import load_rules

# =============================================================================
# agent_config_at tests
# =============================================================================


class TestAgentConfigAt:
    """Test loading agent config from framework."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_loads_excludes_and_overrides(self, tmp_path: Path, make_config_file) -> None:
        config_data = {
            "agent": "claude",
            "excludes": ["S4", "S5"],
            "overrides": {
                "E2-no-ritual-section": {"severity": "medium"},
                "E5-no-grep-guidance": {"severity": "low", "disabled": True},
            },
        }
        config_path = make_config_file(yaml.dump(config_data), subdir="agents/claude")

        result = agent_config_at(config_path)

        assert result.excludes == ["S4", "S5"]
        assert result.overrides["E2-no-ritual-section"] == {"severity": "medium"}
        assert result.overrides["E5-no-grep-guidance"] == {"severity": "low", "disabled": True}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_config_without_excludes_or_overrides(self, tmp_path: Path, make_config_file) -> None:
        config_data = {"agent": "claude", "vars": {"instruction_files": "CLAUDE.md"}}
        config_path = make_config_file(yaml.dump(config_data), subdir=".", name="config.yml")

        result = agent_config_at(config_path)

        assert result.excludes == []
        assert result.overrides == {}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_loads_prefix_name_core(self, tmp_path: Path, make_config_file) -> None:
        config_data = {
            "agent": "claude",
            "prefix": "CLAUDE",
            "name": "Claude Code",
            "core": False,
            "excludes": ["CODEX:*"],
        }
        config_path = make_config_file(yaml.dump(config_data), subdir="agents/claude")

        result = agent_config_at(config_path)

        assert result.prefix == "CLAUDE"
        assert result.name == "Claude Code"
        assert result.excludes == ["CODEX:*"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_missing_new_fields_default(self, tmp_path: Path, make_config_file) -> None:
        """Config without prefix/name/core gets empty defaults."""
        config_data = {"agent": "claude"}
        config_path = make_config_file(yaml.dump(config_data), subdir="agents/claude")

        result = agent_config_at(config_path)

        assert result.prefix == ""
        assert result.name == ""


# =============================================================================
# _apply_agent_overrides tests
# =============================================================================


def _make_rule(rule_id: str, checks: list[Check], severity: Severity = Severity.MEDIUM) -> Rule:
    """Helper to create a Rule with given checks."""
    return Rule(
        id=rule_id,
        title=f"Rule {rule_id}",
        category=Category.STRUCTURE,
        type=RuleType.DETERMINISTIC,
        severity=severity,
        checks=checks,
    )


# =============================================================================
# load_rules agent integration tests
# =============================================================================


class TestLoadRulesExcludes:
    """Test that agent excludes remove rules from the loaded set."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_excludes_removes_rules(self, tmp_path: Path, use_agent_configs) -> None:
        """Excluded rule IDs are filtered out."""
        # Create a minimal rules dir with two rules (new format: rule.md in slug dirs)
        for slug, coord in (("rule-a", "CORE:S:0001"), ("rule-b", "CORE:S:0002")):
            rule_dir = tmp_path / "core" / "structure" / slug
            rule_dir.mkdir(parents=True)
            (rule_dir / "rule.md").write_text(
                f'---\nid: "{coord}"\ntitle: Rule {coord}\ncategory: structure\n'
                f"type: deterministic\nlevel: L2\nslug: {slug}\n"
                f"targets: '{{{{instruction_files}}}}'\nbacked_by:\n  - anthropic-docs\n---\n"
            )

        use_agent_configs({"test": {"excludes": ["CORE:S:0001"]}})
        with patch("reporails_cli.core.platform.rules.registry._agent_prefixes", return_value=frozenset({"OTHER"})):
            rules = load_rules(RunContext(), [tmp_path], agent="test")

        assert "CORE:S:0001" not in rules
        assert "CORE:S:0002" in rules

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_excludes_nonexistent_rule_is_noop(self, tmp_path: Path, use_agent_configs) -> None:
        """Excluding a rule ID that doesn't exist is harmless."""
        rule_dir = tmp_path / "core" / "structure" / "rule-a"
        rule_dir.mkdir(parents=True)
        (rule_dir / "rule.md").write_text(
            '---\nid: "CORE:S:0001"\ntitle: Rule CORE:S:0001\ncategory: structure\n'
            "type: deterministic\nlevel: L2\nslug: rule-a\n"
            "targets: '{{instruction_files}}'\nbacked_by:\n  - anthropic-docs\n---\n"
        )

        use_agent_configs({"test": {"excludes": ["NONEXISTENT"]}})
        with patch("reporails_cli.core.platform.rules.registry._agent_prefixes", return_value=frozenset({"OTHER"})):
            rules = load_rules(RunContext(), [tmp_path], agent="test")

        assert "CORE:S:0001" in rules

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_agent_skips_processing(self, tmp_path: Path) -> None:
        """Empty agent string skips agent config loading entirely."""
        rule_dir = tmp_path / "core" / "structure" / "rule-a"
        rule_dir.mkdir(parents=True)
        (rule_dir / "rule.md").write_text(
            '---\nid: "CORE:S:0001"\ntitle: Rule CORE:S:0001\ncategory: structure\n'
            "type: deterministic\nlevel: L2\nslug: rule-a\n"
            "targets: '{{instruction_files}}'\nbacked_by:\n  - anthropic-docs\n---\n"
        )

        rules = load_rules(RunContext(), [tmp_path], agent="")

        assert "CORE:S:0001" in rules

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_glob_excludes_match_namespaced_rules(self, tmp_path: Path, use_agent_configs) -> None:
        """Glob pattern CLAUDE:* excludes all CLAUDE-namespaced rules."""
        rule_fm = (
            '---\nid: "{}"\ntitle: Rule {}\ncategory: structure\n'
            "type: deterministic\nlevel: L2\nslug: {}\n"
            "targets: '{{{{instruction_files}}}}'\nbacked_by:\n  - anthropic-docs\n---\n"
        )
        for slug, coord in (
            ("core-rule", "CORE:S:0001"),
            ("claude-rule-a", "CLAUDE:S:0004"),
            ("claude-rule-b", "CLAUDE:C:0002"),
            ("codex-rule", "CODEX:S:0001"),
        ):
            rule_dir = tmp_path / "core" / "structure" / slug
            rule_dir.mkdir(parents=True)
            (rule_dir / "rule.md").write_text(rule_fm.format(coord, coord, slug))

        use_agent_configs({"copilot": {"prefix": "COPILOT", "excludes": ["CLAUDE:*", "CODEX:*"]}})
        with patch("reporails_cli.core.platform.rules.registry._agent_prefixes", return_value=frozenset({"OTHER"})):
            rules = load_rules(RunContext(), [tmp_path], agent="copilot")

        assert "CORE:S:0001" in rules
        assert "CLAUDE:S:0004" not in rules
        assert "CLAUDE:C:0002" not in rules
        assert "CODEX:S:0001" not in rules

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_exact_and_glob_excludes_coexist(self, tmp_path: Path, use_agent_configs) -> None:
        """Exact IDs and glob patterns work together in excludes."""
        rule_fm = (
            '---\nid: "{}"\ntitle: Rule {}\ncategory: structure\n'
            "type: deterministic\nlevel: L2\nslug: {}\n"
            "targets: '{{{{instruction_files}}}}'\nbacked_by:\n  - anthropic-docs\n---\n"
        )
        for slug, coord in (
            ("core-a", "CORE:S:0001"),
            ("core-b", "CORE:S:0002"),
            ("claude-a", "CLAUDE:S:0004"),
        ):
            rule_dir = tmp_path / "core" / "structure" / slug
            rule_dir.mkdir(parents=True)
            (rule_dir / "rule.md").write_text(rule_fm.format(coord, coord, slug))

        use_agent_configs({"test": {"excludes": ["CORE:S:0001", "CLAUDE:*"]}})
        with patch("reporails_cli.core.platform.rules.registry._agent_prefixes", return_value=frozenset({"OTHER"})):
            rules = load_rules(RunContext(), [tmp_path], agent="test")

        assert "CORE:S:0001" not in rules  # exact exclude
        assert "CORE:S:0002" in rules  # not excluded
        assert "CLAUDE:S:0004" not in rules  # glob exclude


# =============================================================================
# Prefix-based namespace filtering tests
# =============================================================================


class TestPrefixNamespaceFiltering:
    """Test that agent_config.prefix is used for namespace filtering."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_prefix_from_config_used(self, tmp_path: Path, use_agent_configs) -> None:
        """When agent_config.prefix is set, it's used instead of agent.upper()."""
        rule_fm = (
            '---\nid: "{}"\ntitle: Rule {}\ncategory: structure\n'
            "type: deterministic\nlevel: L2\nslug: {}\n"
            "targets: '{{{{instruction_files}}}}'\nbacked_by:\n  - anthropic-docs\n---\n"
        )
        for slug, coord in (
            ("core-rule", "CORE:S:0001"),
            ("myagent-rule", "MYPREFIX:S:0001"),
            ("other-rule", "OTHER:S:0001"),
        ):
            rule_dir = tmp_path / "core" / "structure" / slug
            rule_dir.mkdir(parents=True)
            (rule_dir / "rule.md").write_text(rule_fm.format(coord, coord, slug))

        # Agent name is "myagent" but prefix is "MYPREFIX" — prefix should win
        use_agent_configs({"myagent": {"prefix": "MYPREFIX"}})
        with patch("reporails_cli.core.platform.rules.registry._agent_prefixes", return_value=frozenset({"OTHER"})):
            rules = load_rules(RunContext(), [tmp_path], agent="myagent")

        assert "CORE:S:0001" in rules
        assert "MYPREFIX:S:0001" in rules
        assert "OTHER:S:0001" not in rules

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_fallback_to_agent_upper_without_prefix(self, tmp_path: Path, use_agent_configs) -> None:
        """Without prefix in config, falls back to agent.upper()."""
        rule_fm = (
            '---\nid: "{}"\ntitle: Rule {}\ncategory: structure\n'
            "type: deterministic\nlevel: L2\nslug: {}\n"
            "targets: '{{{{instruction_files}}}}'\nbacked_by:\n  - anthropic-docs\n---\n"
        )
        for slug, coord in (
            ("core-rule", "CORE:S:0001"),
            ("claude-rule", "CLAUDE:S:0004"),
            ("other-rule", "OTHER:S:0001"),
        ):
            rule_dir = tmp_path / "core" / "structure" / slug
            rule_dir.mkdir(parents=True)
            (rule_dir / "rule.md").write_text(rule_fm.format(coord, coord, slug))

        # No prefix — agent.upper() = "CLAUDE" used for filtering
        use_agent_configs({"claude": {"excludes": []}})
        with patch("reporails_cli.core.platform.rules.registry._agent_prefixes", return_value=frozenset({"OTHER"})):
            rules = load_rules(RunContext(), [tmp_path], agent="claude")

        assert "CORE:S:0001" in rules
        assert "CLAUDE:S:0004" in rules
        assert "OTHER:S:0001" not in rules


# =============================================================================
# Glob exclude unit tests (fnmatch behavior)
# =============================================================================


# =============================================================================
# auto_detect_agent tests
# =============================================================================


def _detected(agent_id: str, files: list[str] | None = None) -> DetectedAgent:
    """Create a DetectedAgent stub for a known agent."""
    return DetectedAgent(
        agent_type=get_known_agents(RunContext())[agent_id],
        instruction_files=[Path(f) for f in files] if files else [],
    )


# =============================================================================
# Codex/generic disambiguation tests
# =============================================================================


def _make_detected(agent_id: str, instruction_files: list[str], config_files: list[str] | None = None) -> DetectedAgent:
    """Create a DetectedAgent with instruction and config files."""
    return DetectedAgent(
        agent_type=get_known_agents(RunContext())[agent_id],
        instruction_files=[Path(f) for f in instruction_files],
        config_files=[Path(f) for f in (config_files or [])],
    )


class TestCodexGenericDisambiguation:
    """Three-tier codex/generic disambiguation on AGENTS.md projects."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_tier1_override_file_picks_codex(self, tmp_path: Path) -> None:
        """AGENTS.override.md present → codex (definitive)."""
        detected = [
            _make_detected("codex", ["AGENTS.md", "AGENTS.override.md"]),
            _make_detected("generic", ["AGENTS.md"]),
        ]
        result = _disambiguate_codex_generic(RunContext().home().user_home, detected, tmp_path)
        ids = {a.agent_type.id for a in result}
        assert "codex" in ids
        assert "generic" not in ids

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_tier2_config_toml_picks_codex(self, tmp_path: Path) -> None:
        """.codex/config.toml present → codex (definitive)."""
        detected = [
            _make_detected("codex", ["AGENTS.md"], [".codex/config.toml"]),
            _make_detected("generic", ["AGENTS.md"]),
        ]
        result = _disambiguate_codex_generic(RunContext().home().user_home, detected, tmp_path)
        ids = {a.agent_type.id for a in result}
        assert "codex" in ids
        assert "generic" not in ids

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_tier3_global_config_plus_gitignore(self, tmp_path: Path) -> None:
        """~/.codex/config.toml + .codex in .gitignore → codex (assumed)."""
        (tmp_path / ".gitignore").write_text(".codex/\n")
        detected = [
            _make_detected("codex", ["AGENTS.md"]),
            _make_detected("generic", ["AGENTS.md"]),
        ]
        with patch("reporails_cli.core.discovery.agents.Path.home", return_value=tmp_path / "fakehome"):
            # No global config → should NOT pick codex
            result = _disambiguate_codex_generic(RunContext().home().user_home, detected, tmp_path)
            assert {a.agent_type.id for a in result} == {"generic"}

            # Create global config → should pick codex
            (tmp_path / "fakehome" / ".codex").mkdir(parents=True)
            (tmp_path / "fakehome" / ".codex" / "config.toml").write_text("")
            result = _disambiguate_codex_generic(RunContext().home().user_home, detected, tmp_path)
            assert {a.agent_type.id for a in result} == {"codex"}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_tier3_override_in_gitignore(self, tmp_path: Path) -> None:
        """~/.codex/config.toml + AGENTS.override in .gitignore → codex."""
        (tmp_path / ".gitignore").write_text("AGENTS.override.md\n")
        detected = [
            _make_detected("codex", ["AGENTS.md"]),
            _make_detected("generic", ["AGENTS.md"]),
        ]
        with patch("reporails_cli.core.discovery.agents.Path.home", return_value=tmp_path / "fakehome"):
            (tmp_path / "fakehome" / ".codex").mkdir(parents=True)
            (tmp_path / "fakehome" / ".codex" / "config.toml").write_text("")
            result = _disambiguate_codex_generic(RunContext().home().user_home, detected, tmp_path)
            assert {a.agent_type.id for a in result} == {"codex"}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_signals_picks_generic(self, tmp_path: Path) -> None:
        """No codex markers → generic wins, codex dropped."""
        detected = [
            _make_detected("codex", ["AGENTS.md"]),
            _make_detected("generic", ["AGENTS.md"]),
        ]
        result = _disambiguate_codex_generic(RunContext().home().user_home, detected, tmp_path)
        ids = {a.agent_type.id for a in result}
        assert "generic" in ids
        assert "codex" not in ids

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_generic_returns_unchanged(self, tmp_path: Path) -> None:
        """Without generic in the list, disambiguation is a no-op."""
        detected = [_make_detected("codex", ["AGENTS.md"])]
        result = _disambiguate_codex_generic(RunContext().home().user_home, detected, tmp_path)
        assert len(result) == 1
        assert result[0].agent_type.id == "codex"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_codex_returns_unchanged(self, tmp_path: Path) -> None:
        """Without codex in the list, disambiguation is a no-op."""
        detected = [_make_detected("generic", ["AGENTS.md"])]
        result = _disambiguate_codex_generic(RunContext().home().user_home, detected, tmp_path)
        assert len(result) == 1
        assert result[0].agent_type.id == "generic"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_other_agents_preserved(self, tmp_path: Path) -> None:
        """Claude and copilot are untouched by disambiguation."""
        detected = [
            _make_detected("claude", ["CLAUDE.md"]),
            _make_detected("codex", ["AGENTS.md"]),
            _make_detected("generic", ["AGENTS.md"]),
            _make_detected("copilot", [".github/copilot-instructions.md"]),
        ]
        result = _disambiguate_codex_generic(RunContext().home().user_home, detected, tmp_path)
        ids = {a.agent_type.id for a in result}
        assert "claude" in ids
        assert "copilot" in ids
        assert "generic" in ids
        assert "codex" not in ids
