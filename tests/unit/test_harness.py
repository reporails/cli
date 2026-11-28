"""Unit tests for core.harness — rule harness engine."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

import pytest

from reporails_cli.core.lint.harness import fixture_mapper
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonValue
from reporails_cli.core.platform.dto.lint import LintError
from reporails_cli.core.platform.dto.models import Check, FileTypeDeclaration
from tests.fake_models import no_models

# ── Helpers ──────────────────────────────────────────────────────────


def _c(d: dict) -> Check:
    """Wrap a scaffold-test check dict as a Check (id is required but unused by scaffolding)."""
    return Check.model_validate({"id": "CORE.S.0001.check", **d})


def _ft(
    name: str = "main",
    patterns: tuple[str, ...] = ("**/*.md",),
    required: bool = False,
    properties: dict | None = None,
) -> FileTypeDeclaration:
    """Create a FileTypeDeclaration for testing."""
    return FileTypeDeclaration(
        name=name,
        patterns=patterns,
        required=required,
        properties=properties or {},
    )


def _fts_claude() -> list[FileTypeDeclaration]:
    """Return a minimal Claude-like file type set for testing."""
    return [
        _ft("main", ("**/CLAUDE.md",), required=True),
        _ft("rules", (".claude/rules/**/*.md",)),
    ]


def _fts_with_skills() -> list[FileTypeDeclaration]:
    """Return file types including skills."""
    return [*_fts_claude(), _ft("skills", (".claude/skills/**/*.md",))]


def _make_rule_dir(tmp_path: Path, slug: str, frontmatter: str, body: str = "") -> Path:
    """Create a minimal rule directory with rule.md."""
    rule_dir = tmp_path / "core" / slug
    rule_dir.mkdir(parents=True)
    (rule_dir / "rule.md").write_text(f"---\n{frontmatter}\n---\n\n{body}")
    return rule_dir


def _folders(root: Path) -> dict[Path, list[Path]]:
    """The agent folders found under the rules root `root`, as rule discovery takes them."""
    return {root: [folder for folder, _ in RunContext().rules().configs_under(root)]}


def _agent_args(root: Path, agent: str) -> tuple[str, Path, Iterable[Mapping[str, JsonValue]], list[str]]:
    """What `load_agent_config` takes for `agent`'s config under the rules root `root`."""
    run = RunContext()
    config_path = run.rules().config_path(agent, root)
    return (
        agent,
        config_path,
        run.rules().file_type_documents(agent, [root]),
        run.rules().config_at(config_path).excludes,
    )


def _lint(root: Path, **filters: str) -> list[LintError]:
    """Discover the rules under `root` and run the structural lint over them."""
    from reporails_cli.core.lint.harness_discovery import discover_rules
    from reporails_cli.core.lint.harness_quality import lint_rules

    return lint_rules(discover_rules(_folders(root), **filters))


def _make_fixtures(rule_dir: Path, pass_content: str | None, fail_content: str | None) -> None:
    """Create pass/fail fixture files in a rule directory."""
    if pass_content is not None:
        pass_dir = rule_dir / "tests" / "pass"
        pass_dir.mkdir(parents=True)
        (pass_dir / "CLAUDE.md").write_text(pass_content)
    if fail_content is not None:
        fail_dir = rule_dir / "tests" / "fail"
        fail_dir.mkdir(parents=True)
        (fail_dir / "CLAUDE.md").write_text(fail_content)


def _make_agent_config(tmp_path: Path, agent: str = "claude") -> None:
    """Create a minimal agent config.yml with file_types."""
    config_dir = tmp_path / "agents" / agent
    config_dir.mkdir(parents=True)
    (config_dir / "config.yml").write_text(
        "agent: claude\nprefix: CLAUDE\n"
        "file_types:\n"
        "  main:\n"
        '    patterns: ["**/CLAUDE.md"]\n'
        "    required: true\n"
        "    properties:\n"
        "      format: freeform\n"
        "      scope: global\n"
    )


def _make_checks_yml(rule_dir: Path, yml_content: str) -> None:
    """Create a checks.yml file in a rule directory."""
    (rule_dir / "checks.yml").write_text(yml_content)


# ── Discovery tests ─────────────────────────────────────────────────


class TestDiscoverRules:
    """Tests for discover_rules(RunContext())."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_discovers_rule_in_core(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import discover_rules

        _make_rule_dir(
            tmp_path,
            "test-rule",
            "id: CORE:S:0001\nslug: test-rule\ntitle: Test Rule\n"
            "category: structure\ntype: mechanical\nlevel: L1\nchecks: []",
        )

        rules = discover_rules(_folders(tmp_path))
        assert len(rules) == 1
        assert rules[0].rule_id == "CORE:S:0001"
        assert rules[0].slug == "test-rule"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_filter_by_rule_id(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import discover_rules

        _make_rule_dir(
            tmp_path,
            "rule-a",
            "id: CORE:S:0001\nslug: rule-a\ntitle: Rule A\n"
            "category: structure\ntype: mechanical\nlevel: L1\nchecks: []",
        )
        _make_rule_dir(
            tmp_path,
            "rule-b",
            "id: CORE:S:0002\nslug: rule-b\ntitle: Rule B\n"
            "category: structure\ntype: mechanical\nlevel: L1\nchecks: []",
        )

        rules = discover_rules(_folders(tmp_path), filter_rule="CORE:S:0002")
        assert len(rules) == 1
        assert rules[0].rule_id == "CORE:S:0002"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_excludes(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import discover_rules

        _make_rule_dir(
            tmp_path,
            "excluded",
            "id: CLAUDE:S:0004\nslug: excluded\ntitle: Excluded\n"
            "category: structure\ntype: mechanical\nlevel: L1\nchecks: []",
        )

        rules = discover_rules(_folders(tmp_path), excludes=["CLAUDE:*"])
        assert len(rules) == 0

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_discovers_agent_rules(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import discover_rules

        # Agent dirs sit alongside core/ and need a config.yml
        agent_dir = tmp_path / "claude"
        agent_dir.mkdir(parents=True)
        (agent_dir / "config.yml").write_text("agent: claude\nprefix: CLAUDE\n")
        rule_dir = agent_dir / "test-rule"
        rule_dir.mkdir()
        (rule_dir / "rule.md").write_text(
            "---\nid: CLAUDE:S:0004\nslug: test-rule\ntitle: Agent Rule\n"
            "category: structure\ntype: mechanical\nlevel: L1\nchecks: []\n---\n"
        )

        rules = discover_rules(_folders(tmp_path))
        assert len(rules) == 1
        assert rules[0].rule_id == "CLAUDE:S:0004"


# ── Agent config tests ───────────────────────────────────────────────


class TestLoadAgentConfig:
    """Tests for load_agent_config(RunContext())."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_loads_file_types_and_excludes(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import load_agent_config

        config_dir = tmp_path / "claude"
        config_dir.mkdir(parents=True)
        (config_dir / "config.yml").write_text(
            "agent: claude\nprefix: CLAUDE\n"
            "file_types:\n"
            "  main:\n"
            '    patterns: ["**/CLAUDE.md"]\n'
            "    required: true\n"
            "    properties:\n"
            "      format: freeform\n"
            "excludes:\n  - CORE:S:0010\n"
        )

        file_types, excludes = load_agent_config(*_agent_args(tmp_path, "claude"))
        type_names = {ft.name for ft in file_types}
        assert "main" in type_names
        assert excludes == ["CORE:S:0010"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_generic_excludes_come_from_core_dir_of_given_root(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import load_agent_config

        (tmp_path / "core").mkdir()
        (tmp_path / "core" / "config.yml").write_text(
            "agent: generic\nprefix: CORE\nfile_types:\n  main:\n    patterns: ['**/AGENTS.md']\n"
            "excludes:\n  - CORE:S:0042\n"
        )

        _file_types, excludes = load_agent_config(*_agent_args(tmp_path, "generic"))
        assert excludes == ["CORE:S:0042"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_missing_config_returns_empty(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import load_agent_config

        file_types, excludes = load_agent_config(*_agent_args(tmp_path, "nonexistent"))
        assert file_types == []
        assert excludes == []


# ── Mechanical check tests ───────────────────────────────────────────


class TestMechanicalChecks:
    """Tests for mechanical check execution in harness context."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_exists_pass(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import HarnessStatus, run_rule

        rule_dir = _make_rule_dir(
            tmp_path,
            "file-exists",
            "id: CORE:S:0001\nslug: file-exists\ntitle: File Exists\n"
            "category: structure\ntype: mechanical\nlevel: L1\nmatch: {}\n"
            "checks:\n- id: CORE.S.0001.file-exists\n  type: mechanical\n"
            "  severity: medium\n  name: file-exists\n  check: file_exists",
        )
        _make_fixtures(rule_dir, "# Test\n", None)  # pass fixture only

        from reporails_cli.core.lint.harness import RuleInfo

        info = RuleInfo(
            rule_id="CORE:S:0001",
            slug="file-exists",
            title="File Exists",
            category="structure",
            checks=[
                {"id": "CORE.S.0001.file-exists", "type": "mechanical", "severity": "medium", "check": "file_exists"}
            ],
            rule_dir=rule_dir,
        )

        result = run_rule(RunContext(), info, _fts_claude(), fixture_mapper(RunContext(), no_models()), frozenset())
        assert result.status == HarnessStatus.PASSED

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_not_implemented(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import HarnessStatus, RuleInfo, run_rule

        rule_dir = _make_rule_dir(
            tmp_path,
            "empty-checks",
            "id: CORE:S:0099\nslug: empty\ntitle: Empty\ncategory: structure\ntype: mechanical\nlevel: L1\nchecks: []",
        )

        info = RuleInfo(
            rule_id="CORE:S:0099",
            slug="empty",
            title="Empty",
            category="structure",
            checks=[],
            rule_dir=rule_dir,
        )

        result = run_rule(RunContext(), info, [], fixture_mapper(RunContext(), no_models()), frozenset())
        assert result.status == HarnessStatus.NOT_IMPLEMENTED

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_fixtures(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import HarnessStatus, RuleInfo, run_rule

        rule_dir = _make_rule_dir(
            tmp_path,
            "no-fixtures",
            "id: CORE:S:0098\nslug: no-fix\ntitle: No Fix\n"
            "category: structure\ntype: mechanical\nlevel: L1\n"
            "checks:\n- id: CORE.S.0098.check\n  type: mechanical\n  severity: medium\n  check: file_exists",
        )

        info = RuleInfo(
            rule_id="CORE:S:0098",
            slug="no-fix",
            title="No Fix",
            category="structure",
            checks=[{"id": "CORE.S.0098.check", "type": "mechanical", "severity": "medium", "check": "file_exists"}],
            rule_dir=rule_dir,
        )

        result = run_rule(RunContext(), info, [], fixture_mapper(RunContext(), no_models()), frozenset())
        assert result.status == HarnessStatus.NO_FIXTURES


# ── Deterministic check tests ────────────────────────────────────────


class TestDeterministicChecks:
    """Tests for deterministic (regex) check execution in harness context."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_pass_fixture_no_violation(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import HarnessStatus, RuleInfo, run_rule

        rule_dir = _make_rule_dir(
            tmp_path,
            "det-rule",
            "id: CORE:S:0003\nslug: det-rule\ntitle: Det Rule\n"
            "category: structure\ntype: deterministic\nlevel: L1\nmatch: {}\n",
        )
        _make_checks_yml(
            rule_dir,
            "checks:\n"
            "- id: CORE.S.0003.check\n"
            "  message: Wall of prose\n"
            "  severity: medium\n"
            "  paths:\n    include: ['**/*.md']\n"
            "  pattern-regex: '\\.\\s+[A-Z][a-z]+\\s.*\\.\\s+[A-Z][a-z]+\\s.*\\.'\n",
        )
        # Pass fixture: structured content (no wall-of-prose)
        _make_fixtures(
            rule_dir,
            "## Commands\n\n- Build: `npm run build`\n- Test: `npm test`\n",
            "This project uses npm for building. You should run npm run build. "
            "For testing use jest and run npm test. The linter is eslint.\n",
        )

        info = RuleInfo(
            rule_id="CORE:S:0003",
            slug="det-rule",
            title="Det Rule",
            category="structure",
            checks=[
                {
                    "id": "CORE.S.0003.check",
                    "type": "deterministic",
                    "severity": "medium",
                    "paths": {"include": ["**/*.md"]},
                    "pattern-regex": "\\.\\s+[A-Z][a-z]+\\s.*\\.\\s+[A-Z][a-z]+\\s.*\\.",
                    "expect": "absent",
                }
            ],
            rule_dir=rule_dir,
        )

        result = run_rule(RunContext(), info, _fts_claude(), fixture_mapper(RunContext(), no_models()), frozenset())
        assert result.status == HarnessStatus.PASSED

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_expect_present_deterministic(self, tmp_path: Path) -> None:
        """expect=present deterministic: finding = pass, no finding = violation."""
        from reporails_cli.core.lint.harness import HarnessStatus, RuleInfo, run_rule

        rule_dir = _make_rule_dir(
            tmp_path,
            "evidence-rule",
            "id: CORE:C:0001\nslug: evidence-rule\ntitle: Evidence Rule\n"
            "category: coherence\ntype: deterministic\nseverity: medium\nbacked_by: [x]\nmatch: {}\n",
        )
        _make_checks_yml(
            rule_dir,
            "checks:\n"
            "- id: CORE.C.0001.check\n"
            "  message: Has project context\n"
            "  severity: medium\n"
            "  paths:\n    include: ['**/*.md']\n"
            "  pattern-regex: '## (Commands|Architecture)'\n",
        )
        # Pass: heading present (evidence found → pass)
        # Fail: heading absent (no evidence → violation)
        _make_fixtures(
            rule_dir,
            "# Project\n\n## Commands\n\n- Build: `make`\n",
            "# Project\n\nSome random text without headings.\n",
        )

        info = RuleInfo(
            rule_id="CORE:C:0001",
            slug="evidence-rule",
            title="Evidence Rule",
            category="coherence",
            checks=[
                {
                    "id": "CORE.C.0001.check",
                    "type": "deterministic",
                    "severity": "medium",
                    "expect": "present",
                    "paths": {"include": ["**/*.md"]},
                    "pattern-regex": "## (Commands|Architecture)",
                }
            ],
            rule_dir=rule_dir,
        )

        result = run_rule(RunContext(), info, _fts_claude(), fixture_mapper(RunContext(), no_models()), frozenset())
        assert result.status == HarnessStatus.PASSED


# ── Batch runner tests ───────────────────────────────────────────────


class TestRunHarness:
    """Tests for run_harness(RunContext()) batch runner."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_runs_all_discovered_rules(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import run_harness

        _make_agent_config(tmp_path)
        rule_dir = _make_rule_dir(
            tmp_path,
            "batch-rule",
            "id: CORE:S:0001\nslug: batch-rule\ntitle: Batch Rule\n"
            "category: structure\ntype: mechanical\nlevel: L1\nmatch: {}\n"
            "checks:\n- id: CORE.S.0001.check\n  type: mechanical\n  severity: medium\n  check: file_exists",
        )
        _make_fixtures(rule_dir, "# Test\n", None)

        results = run_harness(RunContext(), tmp_path, models=no_models())
        assert len(results) >= 1
        assert results[0].rule_id == "CORE:S:0001"


# ── git_marker tests ─────────────────────────────────────────────────


class TestGitMarker:
    """Tests for .git_marker workaround in git_tracked probe."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_git_marker_detected(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.mechanical.checks import git_tracked

        (tmp_path / ".git_marker").touch()
        result = git_tracked(RunContext(), tmp_path, {}, [])
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_git_dir_detected(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.mechanical.checks import git_tracked

        (tmp_path / ".git").mkdir()
        result = git_tracked(RunContext(), tmp_path, {}, [])
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_git_fails(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.mechanical.checks import git_tracked

        result = git_tracked(RunContext(), tmp_path, {}, [])
        assert not result.passed


# ── Fixture discovery (non-.md) tests ──────────────────────────────


class TestFixtureDiscovery:
    """Tests for non-.md fixture file discovery (P1)."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_json_fixture_discovered_in_deterministic_check(self, tmp_path: Path) -> None:
        """D check should scan non-.md files (e.g. settings.json) in fixtures."""
        from reporails_cli.core.lint.harness import HarnessStatus, RuleInfo, run_rule

        rule_dir = _make_rule_dir(
            tmp_path,
            "json-rule",
            "id: CORE:S:0099\nslug: json-rule\ntitle: JSON Rule\n"
            "category: structure\ntype: deterministic\nlevel: L1\nmatch: {type: config}\n",
        )
        _make_checks_yml(
            rule_dir,
            "checks:\n"
            "- id: CORE.S.0099.check\n"
            "  message: Bad setting\n"
            "  severity: medium\n"
            "  paths:\n    include: ['**/*.json']\n"
            "  pattern-regex: 'dangerous_setting'\n",
        )
        # Pass fixture: .json file without violation
        pass_dir = rule_dir / "tests" / "pass" / ".claude"
        pass_dir.mkdir(parents=True)
        (pass_dir / "settings.json").write_text('{"safe": true}')
        # Fail fixture: .json file with violation
        fail_dir = rule_dir / "tests" / "fail" / ".claude"
        fail_dir.mkdir(parents=True)
        (fail_dir / "settings.json").write_text('{"dangerous_setting": true}')

        info = RuleInfo(
            rule_id="CORE:S:0099",
            slug="json-rule",
            title="JSON Rule",
            category="structure",
            checks=[
                {
                    "id": "CORE.S.0099.check",
                    "type": "deterministic",
                    "severity": "medium",
                    "expect": "absent",
                    "paths": {"include": ["**/*.json"]},
                    "pattern-regex": "dangerous_setting",
                }
            ],
            rule_dir=rule_dir,
        )

        file_types = [*_fts_claude(), _ft("config", (".claude/settings.json",))]
        result = run_rule(RunContext(), info, file_types, fixture_mapper(RunContext(), no_models()), frozenset())
        assert result.status == HarnessStatus.PASSED


# ── Check aliases tests ────────────────────────────────────────────


class TestCheckAliases:
    """Tests for mechanical check aliases."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_tracked_alias(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.mechanical.registry import MECHANICAL_CHECKS

        assert MECHANICAL_CHECKS["file_tracked"] is MECHANICAL_CHECKS["git_tracked"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_memory_dir_exists_alias(self) -> None:
        from reporails_cli.core.lint.mechanical.registry import MECHANICAL_CHECKS

        assert MECHANICAL_CHECKS["memory_dir_exists"] is MECHANICAL_CHECKS["directory_exists"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_total_size_check_alias(self) -> None:
        from reporails_cli.core.lint.mechanical.registry import MECHANICAL_CHECKS

        assert MECHANICAL_CHECKS["total_size_check"] is MECHANICAL_CHECKS["aggregate_byte_size"]


# ── Multi-agent tests ──────────────────────────────────────────────


def _make_multi_agent_config(tmp_path: Path, agent: str, prefix: str, instruction_pattern: str) -> None:
    """Create an agent config with a specific prefix and instruction pattern."""
    config_dir = tmp_path / agent
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "config.yml").write_text(
        f"agent: {agent}\nprefix: {prefix}\n"
        f"file_types:\n"
        f"  main:\n"
        f'    patterns: ["{instruction_pattern}"]\n'
        f"    required: true\n"
        f"    properties:\n"
        f"      format: freeform\n"
    )


class TestPrefixToAgentMap:
    """Tests for _build_prefix_to_agent_map(RunContext())."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_builds_map_from_configs(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import _build_prefix_to_agent_map

        _make_multi_agent_config(tmp_path, "claude", "CLAUDE", "**/CLAUDE.md")
        _make_multi_agent_config(tmp_path, "codex", "CODEX", "**/AGENTS.md")

        mapping = _build_prefix_to_agent_map(RunContext().rules().configs_under(tmp_path))
        assert mapping == {"CLAUDE": "claude", "CODEX": "codex"}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_skips_agent_without_prefix(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import _build_prefix_to_agent_map

        config_dir = tmp_path / "generic"
        config_dir.mkdir(parents=True)
        (config_dir / "config.yml").write_text("agent: generic\nfile_types:\n  main:\n    patterns: ['**/*.md']\n")

        mapping = _build_prefix_to_agent_map(RunContext().rules().configs_under(tmp_path))
        assert mapping == {}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty_when_no_agents_dir(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import _build_prefix_to_agent_map

        assert _build_prefix_to_agent_map(RunContext().rules().configs_under(tmp_path)) == {}


class TestGetRuleAgent:
    """Tests for _get_rule_agent()."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_matches_prefix(self) -> None:
        from reporails_cli.core.lint.harness import _get_rule_agent

        prefix_map = {"CLAUDE": "claude", "CODEX": "codex"}
        assert _get_rule_agent("CLAUDE:S:0004", prefix_map) == "claude"
        assert _get_rule_agent("CODEX:S:0001", prefix_map) == "codex"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_core_returns_none(self) -> None:
        from reporails_cli.core.lint.harness import _get_rule_agent

        prefix_map = {"CLAUDE": "claude"}
        assert _get_rule_agent("CORE:S:0001", prefix_map) is None

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_rrails_returns_none(self) -> None:
        from reporails_cli.core.lint.harness import _get_rule_agent

        assert _get_rule_agent("RRAILS:S:0001", {"CLAUDE": "claude"}) is None


class TestMultiAgentHarness:
    """Tests for multi-agent run_harness(RunContext())."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_discovers_rules_from_multiple_agents(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import run_harness

        # Set up claude agent
        _make_multi_agent_config(tmp_path, "claude", "CLAUDE", "**/CLAUDE.md")
        claude_rule_dir = tmp_path / "claude" / "claude-rule"
        claude_rule_dir.mkdir(parents=True)
        (claude_rule_dir / "rule.md").write_text(
            "---\nid: CLAUDE:S:0004\nslug: claude-rule\ntitle: Claude Rule\n"
            "category: structure\ntype: mechanical\nlevel: L1\n"
            "checks:\n- id: CLAUDE.S.0004.check\n  type: mechanical\n  severity: medium\n  check: file_exists\n---\n"
        )
        pass_dir = claude_rule_dir / "tests" / "pass"
        pass_dir.mkdir(parents=True)
        (pass_dir / "CLAUDE.md").write_text("# Test\n")

        # Set up codex agent
        _make_multi_agent_config(tmp_path, "codex", "CODEX", "**/AGENTS.md")
        codex_rule_dir = tmp_path / "codex" / "codex-rule"
        codex_rule_dir.mkdir(parents=True)
        (codex_rule_dir / "rule.md").write_text(
            "---\nid: CODEX:S:0001\nslug: codex-rule\ntitle: Codex Rule\n"
            "category: structure\ntype: mechanical\nlevel: L1\n"
            "checks:\n- id: CODEX.S.0001.check\n  type: mechanical\n  severity: medium\n  check: file_exists\n---\n"
        )
        pass_dir = codex_rule_dir / "tests" / "pass"
        pass_dir.mkdir(parents=True)
        (pass_dir / "AGENTS.md").write_text("# Test\n")

        results = run_harness(RunContext(), tmp_path, models=no_models())
        rule_ids = {r.rule_id for r in results}
        assert "CLAUDE:S:0004" in rule_ids
        assert "CODEX:S:0001" in rule_ids


# ── Scaffold tests ─────────────────────────────────────────────────


class TestGlobToConcrete:
    """Tests for _glob_to_concrete()."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_double_star_md(self) -> None:
        from reporails_cli.core.lint.rule_scaffold import _glob_to_concrete

        assert _glob_to_concrete("**/*.md") == "scaffold.md"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_nested_glob(self) -> None:
        from reporails_cli.core.lint.rule_scaffold import _glob_to_concrete

        assert _glob_to_concrete(".claude/rules/**/*.md") == ".claude/rules/scaffold.md"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_plain_path_preserved(self) -> None:
        from reporails_cli.core.lint.rule_scaffold import _glob_to_concrete

        assert _glob_to_concrete(".claude/settings.json") == ".claude/settings.json"


class TestScaffoldFixture:
    """Tests for _scaffold_fixture()."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_scaffolds_file_for_file_exists(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.rule_scaffold import _scaffold_fixture

        fixture_dir = tmp_path / "fixture"
        fixture_dir.mkdir()
        (fixture_dir / "CLAUDE.md").write_text("# Existing\n")

        checks = [_c({"type": "mechanical", "check": "file_exists", "args": {"path": ".claude/skills/**/*.md"}})]
        result = _scaffold_fixture(fixture_dir, checks, _fts_with_skills())

        assert result is not None
        assert (result / ".claude" / "skills" / "scaffold.md").exists()
        # Original content preserved
        assert (result / "CLAUDE.md").read_text() == "# Existing\n"
        # Cleanup
        import shutil

        shutil.rmtree(result)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_scaffolds_git_marker(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.rule_scaffold import _scaffold_fixture

        fixture_dir = tmp_path / "fixture"
        fixture_dir.mkdir()

        checks = [_c({"type": "mechanical", "check": "git_tracked"})]
        result = _scaffold_fixture(fixture_dir, checks, [])

        assert result is not None
        assert (result / ".git_marker").exists()
        import shutil

        shutil.rmtree(result)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_scaffolds_directory(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.rule_scaffold import _scaffold_fixture

        fixture_dir = tmp_path / "fixture"
        fixture_dir.mkdir()

        checks = [_c({"type": "mechanical", "check": "directory_exists", "args": {"path": ".claude/memory"}})]
        result = _scaffold_fixture(fixture_dir, checks, [])

        assert result is not None
        assert (result / ".claude" / "memory").is_dir()
        import shutil

        shutil.rmtree(result)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_scaffold_for_deterministic_only(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.rule_scaffold import _scaffold_fixture

        fixture_dir = tmp_path / "fixture"
        fixture_dir.mkdir()

        checks = [_c({"type": "deterministic", "id": "test", "severity": "medium", "pattern-regex": "x"})]
        result = _scaffold_fixture(fixture_dir, checks, [])
        assert result is None

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_scaffolds_file_removal_for_file_absent(self, tmp_path: Path) -> None:
        """Pass scaffold removes the forbidden file for file_absent checks."""
        from reporails_cli.core.lint.rule_scaffold import _scaffold_fixture

        fixture_dir = tmp_path / "fixture"
        fixture_dir.mkdir()
        (fixture_dir / "README.md").write_text("# README")

        checks = [_c({"type": "mechanical", "check": "file_absent", "args": {"pattern": "README.md"}})]
        result = _scaffold_fixture(fixture_dir, checks, [])

        assert result is not None
        assert not (result / "README.md").exists()
        import shutil

        shutil.rmtree(result)


# ── Fail scaffold tests ─────────────────────────────────────────────


class TestScaffoldFailFixture:
    """Tests for _scaffold_fail_fixture()."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_filename_mismatch_renames_file(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.rule_scaffold import _scaffold_fail_fixture

        fixture_dir = tmp_path / "fixture"
        fixture_dir.mkdir()
        (fixture_dir / "CLAUDE.md").write_text("# Test")

        checks = [
            _c(
                {
                    "type": "mechanical",
                    "check": "filename_matches_pattern",
                    "args": {"pattern": r"(?i)^(CLAUDE|AGENTS)\.md$", "path": "**/*.md"},
                }
            )
        ]
        result = _scaffold_fail_fixture(fixture_dir, checks, _fts_claude())

        assert result is not None
        # Original file should be renamed to invalid name (preserving extension)
        assert (result / "_scaffold_invalid.md").exists()
        import shutil

        shutil.rmtree(result)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_glob_count_deficit_reduces_files(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.rule_scaffold import _scaffold_fail_fixture

        fixture_dir = tmp_path / "fixture"
        fixture_dir.mkdir()
        (fixture_dir / "a.md").write_text("a")
        (fixture_dir / "b.md").write_text("b")

        checks = [_c({"type": "mechanical", "check": "glob_count", "args": {"pattern": "**/*.md", "min": 2}})]
        result = _scaffold_fail_fixture(fixture_dir, checks, [])

        assert result is not None
        md_files = list(result.glob("**/*.md"))
        assert len(md_files) < 2
        import shutil

        shutil.rmtree(result)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_present_creates_forbidden_file(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.rule_scaffold import _scaffold_fail_fixture

        fixture_dir = tmp_path / "fixture"
        fixture_dir.mkdir()

        checks = [_c({"type": "mechanical", "check": "file_absent", "args": {"pattern": "README.md"}})]
        result = _scaffold_fail_fixture(fixture_dir, checks, [])

        assert result is not None
        assert (result / "README.md").exists()
        import shutil

        shutil.rmtree(result)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_scaffold_for_unsupported_checks(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.rule_scaffold import _scaffold_fail_fixture

        fixture_dir = tmp_path / "fixture"
        fixture_dir.mkdir()

        checks = [_c({"type": "mechanical", "check": "file_exists", "args": {"path": "**/*.md"}})]
        result = _scaffold_fail_fixture(fixture_dir, checks, [])
        assert result is None


class TestFailScaffoldIntegration:
    """End-to-end: rules with structural M checks pass via scaffolding."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_filename_matches_pattern_with_scaffold(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import HarnessStatus, RuleInfo, run_rule

        rule_dir = _make_rule_dir(
            tmp_path,
            "fname-rule",
            "id: CORE:S:0004\nslug: fname-rule\ntitle: Filename Rule\n"
            "category: structure\ntype: mechanical\nlevel: L1\nmatch: {}\n"
            "checks:\n- id: CORE.S.0004.fname\n  type: mechanical\n  severity: medium\n"
            "  check: filename_matches_pattern\n  args:\n    pattern: '(?i)^(CLAUDE|AGENTS)\\.md$'",
        )
        # Pass fixture: properly named file
        pass_dir = rule_dir / "tests" / "pass"
        pass_dir.mkdir(parents=True)
        (pass_dir / "CLAUDE.md").write_text("# Good\n")
        # Fail fixture: empty — scaffold will create invalid name
        fail_dir = rule_dir / "tests" / "fail"
        fail_dir.mkdir(parents=True)
        (fail_dir / "CLAUDE.md").write_text("# Will be renamed\n")

        info = RuleInfo(
            rule_id="CORE:S:0004",
            slug="fname-rule",
            title="Filename Rule",
            category="structure",
            checks=[
                {
                    "id": "CORE.S.0004.fname",
                    "type": "mechanical",
                    "severity": "medium",
                    "check": "filename_matches_pattern",
                    "args": {"pattern": r"(?i)^(CLAUDE|AGENTS)\.md$", "path": "**/*.md"},
                }
            ],
            rule_dir=rule_dir,
        )

        result = run_rule(RunContext(), info, _fts_claude(), fixture_mapper(RunContext(), no_models()), frozenset())
        assert result.status == HarnessStatus.PASSED

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_absent_with_scaffold(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import HarnessStatus, RuleInfo, run_rule

        rule_dir = _make_rule_dir(
            tmp_path,
            "absent-rule",
            "id: CORE:S:0005\nslug: absent-rule\ntitle: Absent Rule\n"
            "category: structure\ntype: mechanical\nlevel: L1\n"
            "checks:\n- id: CORE.S.0005.absent\n  type: mechanical\n  severity: medium\n"
            "  check: file_absent\n  args:\n    pattern: README.md",
        )
        # Pass fixture: no README.md
        pass_dir = rule_dir / "tests" / "pass"
        pass_dir.mkdir(parents=True)
        (pass_dir / "CLAUDE.md").write_text("# Good\n")
        # Fail fixture: empty — scaffold will create README.md
        fail_dir = rule_dir / "tests" / "fail"
        fail_dir.mkdir(parents=True)
        (fail_dir / "CLAUDE.md").write_text("# Test\n")

        info = RuleInfo(
            rule_id="CORE:S:0005",
            slug="absent-rule",
            title="Absent Rule",
            category="structure",
            checks=[
                {
                    "id": "CORE.S.0005.absent",
                    "type": "mechanical",
                    "severity": "medium",
                    "check": "file_absent",
                    "args": {"pattern": "README.md"},
                }
            ],
            rule_dir=rule_dir,
        )

        result = run_rule(RunContext(), info, [], fixture_mapper(RunContext(), no_models()), frozenset())
        assert result.status == HarnessStatus.PASSED


class TestEnforcementPartnerGap:
    """SEAM tests for the enforcement-partner lint (check 5): a rule declaring
    `enforcement_required: true` must name an `enforcement_mechanism`. Reddens if the gap
    check stops firing on an unnamed mechanism or over-fires on a well-declared rule."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_rule_md_that_is_not_utf8_reports_its_load_error_and_its_recovered_frontmatter_findings(
        self, tmp_path: Path
    ) -> None:
        rule_dir = tmp_path / "core" / "bad"
        rule_dir.mkdir(parents=True)
        (rule_dir / "rule.md").write_bytes(
            b"---\nid: CORE:G:0099\nslug: x\ntitle: X\ncategory: governance\ntype: mechanical\n"
            b"enforcement_required: true\nnote: caf\xe9\n---\n"
        )

        errors = _lint(tmp_path)

        assert errors[0].check_name == "checks_schema"
        assert errors[0].message.endswith("is not UTF-8 text")
        assert [e.check_name for e in errors[1:]] == ["required_frontmatter", "enforcement_partner"]
        assert errors[1].message == "core/bad/rule.md: severity: Field required"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_required_without_mechanism_flagged(self, tmp_path: Path) -> None:
        _make_rule_dir(
            tmp_path,
            "gap",
            "id: CORE:G:0099\nslug: x\ntitle: X\ncategory: governance\ntype: mechanical\n"
            "severity: high\nenforcement_required: true\nmatch: {}",
        )
        errors = _lint(tmp_path)
        assert any(e.check_name == "enforcement_partner" for e in errors)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_required_with_mechanism_passes(self, tmp_path: Path) -> None:
        _make_rule_dir(
            tmp_path,
            "declared",
            "id: CORE:G:0099\nslug: x\ntitle: X\ncategory: governance\ntype: mechanical\n"
            "severity: high\nenforcement_required: true\nenforcement_mechanism: hook\nmatch: {}",
        )
        errors = _lint(tmp_path)
        assert not any(e.check_name == "enforcement_partner" for e in errors)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_not_required_passes(self, tmp_path: Path) -> None:
        # A rule that does not declare enforcement_required needs no mechanism.
        _make_rule_dir(
            tmp_path,
            "plain",
            "id: CORE:G:0099\nslug: x\ntitle: X\ncategory: governance\ntype: mechanical\nseverity: high\nmatch: {}",
        )
        errors = _lint(tmp_path)
        assert not any(e.check_name == "enforcement_partner" for e in errors)


class TestLoadFailureLint:
    """A rule that failed to load keeps the checks its readable parts allow; the RuleInfo
    declaration flags reach the lint through the real discover -> lint path."""

    _FM = "slug: x\ntitle: X\ncategory: structure\ntype: mechanical\n"

    @staticmethod
    def _rule(root: Path, folder: str, frontmatter: str, checks: str = "") -> None:
        rule_dir = _make_rule_dir(root, folder, frontmatter)
        if checks:
            (rule_dir / "checks.yml").write_text(checks)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_duplicate_id_is_reported_when_one_copy_fails_to_load(self, tmp_path: Path) -> None:
        fm = f"id: CORE:S:0001\n{self._FM}severity: high"
        self._rule(tmp_path, "a", fm, "checks: [unclosed\n")
        self._rule(tmp_path, "b", fm)

        names = [e.check_name for e in _lint(tmp_path)]

        assert names.count("checks_schema") == 1
        assert names.count("duplicate_rule_id") == 1
        assert "required_frontmatter" not in names

    def _filter_tree(self, root: Path) -> None:
        self._rule(root, "good", f"id: CORE:S:0001\n{self._FM}severity: high")
        bad = root / "core" / "bad"
        bad.mkdir(parents=True)
        (bad / "rule.md").write_bytes(b"---\nid: CORE:S:0002\nnote: caf\xe9\n---\n")
        self._rule(root, "noid", f"{self._FM}severity: high")

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_rule_filter_keeps_only_the_rule_it_names(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness_discovery import discover_rules

        self._filter_tree(tmp_path)

        assert [r.rule_id for r in discover_rules(_folders(tmp_path), filter_rule="CORE:S:0001")] == ["CORE:S:0001"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_rule_filter_naming_a_non_utf8_rule_reports_its_load_error(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness_discovery import discover_rules

        self._filter_tree(tmp_path)

        found = discover_rules(_folders(tmp_path), filter_rule="CORE:S:0002")

        assert [(r.rule_id, r.load_error.endswith("is not UTF-8 text")) for r in found] == [("CORE:S:0002", True)]
        errors = _lint(tmp_path, filter_rule="CORE:S:0002")
        assert errors[0].check_name == "checks_schema"
        assert {e.message for e in errors[1:] if e.check_name == "required_frontmatter"} == {
            "core/bad/rule.md: slug: Field required",
            "core/bad/rule.md: severity: Field required",
            *(f"core/bad/rule.md: {name}: Field required" for name in ("title", "category", "type")),
        }

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_rule_filter_naming_no_rule_finds_nothing(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness_discovery import discover_rules

        self._filter_tree(tmp_path)

        assert discover_rules(_folders(tmp_path), filter_rule="CORE:S:9999") == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_bad_category_is_reported_once_as_invalid(self, tmp_path: Path) -> None:
        self._rule(
            tmp_path, "r", "id: CORE:S:0001\nslug: x\ntitle: X\ncategory: structur\ntype: mechanical\nseverity: high"
        )

        errors = _lint(tmp_path)

        assert [e.check_name for e in errors] == ["invalid_frontmatter"]
        assert errors[0].message.startswith("core/r/rule.md: category: ")

    _WRONG_CHECK = "checks:\n  - id: WRONG.a\n    type: mechanical\n    check: file_exists\n"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_rule_md_field_error_names_rule_md_and_the_checks_are_still_linted(self, tmp_path: Path) -> None:
        self._rule(
            tmp_path,
            "r",
            "id: CORE:S:0001\nslug: x\ntitle: X\ncategory: structur\ntype: mechanical\nseverity: high",
            self._WRONG_CHECK,
        )

        errors = _lint(tmp_path)

        assert sorted(e.check_name for e in errors) == ["check_id_prefix", "invalid_frontmatter"]
        assert next(e for e in errors if e.check_name == "invalid_frontmatter").message.startswith(
            "core/r/rule.md: category: "
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_missing_title_is_reported_once(self, tmp_path: Path) -> None:
        self._rule(tmp_path, "r", "id: CORE:S:0001\nslug: x\ncategory: structure\ntype: mechanical\nseverity: high")

        errors = _lint(tmp_path)

        assert [e.check_name for e in errors] == ["required_frontmatter"]
        assert errors[0].message.startswith("core/r/rule.md: title: ")

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_present_non_text_id_is_invalid_not_missing(self, tmp_path: Path) -> None:
        self._rule(tmp_path, "r", f"id: 5\n{self._FM}severity: high")

        errors = _lint(tmp_path)

        assert [(e.check_name, e.message.startswith("core/r/rule.md: id: ")) for e in errors] == [
            ("invalid_frontmatter", True)
        ]
        assert [e.check_name for e in errors] == ["invalid_frontmatter"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_missing_title_and_a_bad_type_are_both_reported_naming_rule_md(self, tmp_path: Path) -> None:
        self._rule(tmp_path, "r", "id: CORE:S:0001\nslug: x\ncategory: structure\ntype: bogus\nseverity: high")

        errors = _lint(tmp_path)

        assert sorted((e.check_name, e.message.split(": ")[0:2]) for e in errors) == [
            ("invalid_frontmatter", ["core/r/rule.md", "type"]),
            ("required_frontmatter", ["core/r/rule.md", "title"]),
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_bad_check_severity_names_checks_yml_and_the_severity_policy_is_still_reported(
        self, tmp_path: Path
    ) -> None:
        bad = "checks:\n  - id: CORE.S.0001.a\n    type: mechanical\n    check: file_exists\n    severity: bogus\n"
        self._rule(tmp_path, "r", f"id: CORE:S:0001\n{self._FM}", bad)

        errors = _lint(tmp_path)

        assert sorted(e.check_name for e in errors) == ["checks_schema", "required_frontmatter"]
        assert next(e for e in errors if e.check_name == "checks_schema").message.startswith("core/r/checks.yml: ")
        assert next(e for e in errors if e.check_name == "required_frontmatter").message == (
            "core/r/rule.md: severity: Field required"
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_missing_id_gives_one_finding_and_no_check_prefix_findings(self, tmp_path: Path) -> None:
        two = (
            "checks:\n  - id: CORE.S.0001.a\n    type: mechanical\n    check: file_exists\n"
            "  - id: CORE.S.0001.b\n    type: mechanical\n    check: file_exists\n"
        )
        self._rule(tmp_path, "r", f"{self._FM}severity: high", two)

        errors = _lint(tmp_path)

        assert [(e.check_name, e.message.startswith("core/r/rule.md: id: ")) for e in errors] == [
            ("required_frontmatter", True)
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_bad_category_with_a_wrong_check_prefix_reports_both_but_not_the_id_category_match(
        self, tmp_path: Path
    ) -> None:
        fm = "id: CORE:S:0001\nslug: x\ntitle: X\ncategory: structur\ntype: mechanical\nseverity: high"
        self._rule(tmp_path, "r", fm, self._WRONG_CHECK)

        names = sorted(e.check_name for e in _lint(tmp_path))

        assert names == ["check_id_prefix", "invalid_frontmatter"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_malformed_checks_yml_names_checks_yml(self, tmp_path: Path) -> None:
        self._rule(tmp_path, "r", f"id: CORE:S:0001\n{self._FM}severity: high", "checks: [unclosed\n")

        errors = _lint(tmp_path)

        assert [e.check_name for e in errors] == ["checks_schema"]
        assert errors[0].message.startswith("core/r/checks.yml: ")

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_the_registry_scan_logs_the_file_at_fault(self, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
        from reporails_cli.core.platform.rules.registry import _scan_rules

        self._rule(
            tmp_path,
            "r",
            "id: CORE:S:0001\nslug: x\ntitle: X\ncategory: structur\ntype: mechanical\nseverity: high",
            self._WRONG_CHECK,
        )
        self._rule(tmp_path, "c", f"id: CORE:S:0002\n{self._FM}severity: high", "checks: [unclosed\n")

        with caplog.at_level("WARNING"):
            assert _scan_rules(tmp_path) == {}

        logged = " ".join(r.getMessage() for r in caplog.records)
        assert f"{Path('r') / 'rule.md'}: " in logged
        assert f"{Path('c') / 'checks.yml'}: " in logged

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.parametrize("name", ["id", "title"])
    def test_an_empty_id_or_title_is_reported(self, tmp_path: Path, name: str) -> None:
        fields = {"id": "CORE:S:0001", "slug": "x", "title": "X", "category": "structure", "type": "mechanical"}
        fields[name] = '""'
        fm = "\n".join(f"{k}: {v}" for k, v in fields.items()) + "\nseverity: high"
        check = "checks:\n  - id: CORE.S.0001.a\n    type: mechanical\n    check: file_exists\n"
        self._rule(tmp_path, "r", fm, check)

        errors = _lint(tmp_path)

        assert [(e.rule_id, e.check_name, e.message) for e in errors] == [
            (
                "(unknown)" if name == "id" else "CORE:S:0001",
                "required_frontmatter",
                f"core/r/rule.md: {name}: Field required",
            )
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_an_invalid_union_field_gives_one_finding_naming_the_field(self, tmp_path: Path) -> None:
        self._rule(tmp_path, "r", f"id: CORE:S:0001\n{self._FM}severity: high\nmatch:\n  type: 5")

        errors = _lint(tmp_path)

        assert [(e.check_name, e.message) for e in errors] == [
            ("invalid_frontmatter", "core/r/rule.md: match.type: Input should be a valid list or a valid string")
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_union_field_failing_inside_its_list_branch_gives_one_finding(self, tmp_path: Path) -> None:
        self._rule(tmp_path, "r", f"id: CORE:S:0001\n{self._FM}severity: high\nmatch:\n  format:\n    - 1")

        errors = _lint(tmp_path)

        assert [(e.check_name, e.message) for e in errors] == [
            ("invalid_frontmatter", "core/r/rule.md: match.format: Input should be a valid string")
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_field_problems_gives_one_record_per_field_path_without_union_tags(self) -> None:
        from pydantic import ValidationError

        from reporails_cli.core.platform.dto.models import FieldProblem, Rule
        from reporails_cli.core.platform.rules.rule_builder import field_problems

        with pytest.raises(ValidationError) as caught:
            Rule.model_validate({"id": "a", "category": "structure", "type": "mechanical", "match": {"type": 5}})

        assert field_problems(caught.value, Rule) == [
            FieldProblem("title", "Field required", "missing"),
            FieldProblem("match.type", "Input should be a valid list or a valid string", "invalid"),
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_missing_severity_is_flagged(self, tmp_path: Path) -> None:
        self._rule(tmp_path, "r", f"id: CORE:S:0001\n{self._FM}")

        assert [e.message for e in _lint(tmp_path)] == ["core/r/rule.md: severity: Field required"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_rule_with_broken_checks_keeps_its_frontmatter_findings(self, tmp_path: Path) -> None:
        self._rule(
            tmp_path, "r", "id: CORE:G:0001\nslug: x\ncategory: structure\ntype: mechanical", "checks: [unclosed\n"
        )

        errors = _lint(tmp_path)

        assert errors[0].check_name == "checks_schema"
        assert {(e.check_name, e.message) for e in errors[1:]} == {
            ("id_category_match", "ID has category code 'G' (governance) but category field is 'structure'"),
            ("required_frontmatter", "core/r/rule.md: title: Field required"),
            ("required_frontmatter", "core/r/rule.md: severity: Field required"),
        }

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_rule_md_with_no_readable_frontmatter_gets_only_its_load_error(self, tmp_path: Path) -> None:
        rule_dir = tmp_path / "core" / "bad"
        rule_dir.mkdir(parents=True)
        (rule_dir / "rule.md").write_bytes(b"---\n\xff\xfe: [\n---\n")

        assert [e.check_name for e in _lint(tmp_path)] == ["checks_schema"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_rules_whose_id_cannot_be_read_are_not_duplicates_of_each_other(self, tmp_path: Path) -> None:
        for folder in ("a", "b"):
            self._rule(tmp_path, folder, f"{self._FM}severity: high")

        names = [e.check_name for e in _lint(tmp_path)]

        assert "duplicate_rule_id" not in names
        assert names == ["required_frontmatter", "required_frontmatter"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_child_inherits_from_the_good_parent_when_a_broken_duplicate_shares_its_id(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness_discovery import apply_check_inheritance, discover_rules

        good = f"id: CORE:S:0001\n{self._FM}severity: high"
        check = "checks:\n  - id: CORE.S.0001.a\n    type: mechanical\n    check: file_exists\n"
        self._rule(tmp_path, "a", good, check)
        bad = tmp_path / "core" / "b"
        bad.mkdir(parents=True)
        (bad / "rule.md").write_bytes(b"---\nid: CORE:S:0001\nnote: caf\xe9\n---\n")
        self._rule(tmp_path, "c", f"id: CORE:S:0002\n{self._FM}severity: high\ninherited: CORE:S:0001", "checks: []\n")
        rules = discover_rules(_folders(tmp_path))

        apply_check_inheritance(rules)

        child = next(r for r in rules if r.rule_id == "CORE:S:0002")
        assert [c.id for c in child.checks] == ["CORE.S.0001.a"]


# ── The checks a rule runs ───────────────────────────────────────────


def _copy_rules(tmp_path: Path, *slug_dirs: str) -> Path:
    """A rules root with the bundled agent configs and the named bundled rule dirs (`core/<slug>`, `claude/<slug>`)."""
    import shutil

    bundled = RunContext().rules_root()
    root = tmp_path / "rules"
    for agent in ("core", "claude"):
        (root / agent).mkdir(parents=True)
        shutil.copy(bundled / agent / "config.yml", root / agent / "config.yml")
    for slug_dir in slug_dirs:
        shutil.copytree(bundled / slug_dir, root / slug_dir)
    return root


class TestChecksARuleRuns:
    """`ails test` runs the checks `ails check` runs for a rule: one decider."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_superseding_rule_runs_under_ails_test_what_ails_check_runs(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import run_harness
        from reporails_cli.core.lint.regex.compiler import compile_rules
        from reporails_cli.core.platform.rules.registry import load_rules

        root = _copy_rules(tmp_path, "core/hook-valid-event-types", "claude/hook-valid-event-types")
        child_id = "CLAUDE:S:0005"
        ails_check = {c.id for c in compile_rules([load_rules(RunContext(), [root], agent="claude")[child_id]]).checks}

        results = run_harness(RunContext(), root, models=no_models())

        child = next(r for r in results if r.rule_id == child_id)
        ails_test = {run.check_id for run in child.check_runs if run.check_type == "deterministic"}
        assert ails_test == ails_check
