"""Unit tests for core.harness — rule harness engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.agent_read import AgentRead
from reporails_cli.core.platform.dto.lint import LintError
from reporails_cli.core.platform.dto.models import Check, FileTypeDeclaration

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
    return RunContext().rules().agent_folders([root])


def _agent_read(root: Path, agent: str) -> AgentRead:
    """What `load_agent_config` takes for `agent`'s config under the rules root `root`."""
    return RunContext().rules().agent_read(agent, root)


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
    def test_missing_config_returns_empty(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import load_agent_config

        file_types, excludes = load_agent_config(_agent_read(tmp_path, "nonexistent"))
        assert file_types == []
        assert excludes == []


# ── Mechanical check tests ───────────────────────────────────────────


# ── Deterministic check tests ────────────────────────────────────────


# ── Batch runner tests ───────────────────────────────────────────────


# ── git_marker tests ─────────────────────────────────────────────────


# ── Fixture discovery (non-.md) tests ──────────────────────────────


# ── Check aliases tests ────────────────────────────────────────────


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
    def test_skips_agent_without_prefix(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.harness import _build_prefix_to_agent_map

        config_dir = tmp_path / "generic"
        config_dir.mkdir(parents=True)
        (config_dir / "config.yml").write_text("agent: generic\nfile_types:\n  main:\n    patterns: ['**/*.md']\n")

        mapping = _build_prefix_to_agent_map(RunContext().rules().configs_under(tmp_path))
        assert mapping == {}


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

    _WRONG_CHECK = "checks:\n  - id: WRONG.a\n    type: mechanical\n    check: file_exists\n"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_malformed_checks_yml_names_checks_yml(self, tmp_path: Path) -> None:
        self._rule(tmp_path, "r", f"id: CORE:S:0001\n{self._FM}severity: high", "checks: [unclosed\n")

        errors = _lint(tmp_path)

        assert [e.check_name for e in errors] == ["checks_schema"]
        assert errors[0].message.startswith("core/r/checks.yml: ")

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
