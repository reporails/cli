"""Unit tests for the mechanical check runner."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import load_run_exclusions
from reporails_cli.core.lint.mechanical.checks import (
    _safe_float,
)
from reporails_cli.core.lint.mechanical.checks_absent import _scope_dir_from_glob, file_absent
from reporails_cli.core.lint.mechanical.checks_advanced import (
    filename_matches_pattern,
)
from reporails_cli.core.lint.mechanical.registry import MECHANICAL_CHECKS
from reporails_cli.core.lint.mechanical.runner import (
    resolve_location,
    run_mechanical_checks,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import Category, Check, ClassifiedFile, FileMatch, Rule, RuleType, Severity
from tests.unit.run_args import with_run_exclusions


def _cf(root: Path, *rel_paths: str, file_type: str = "main") -> list[ClassifiedFile]:
    """Create ClassifiedFile list from relative paths."""
    return [ClassifiedFile(path=root / p, file_type=file_type) for p in rel_paths]


def _cf_mixed(root: Path, *specs: tuple[str, str]) -> list[ClassifiedFile]:
    """Create ClassifiedFile list from (rel_path, file_type) tuples."""
    return [ClassifiedFile(path=root / p, file_type=ft) for p, ft in specs]


class TestRunMechanicalChecks:
    """Test the runner that dispatches rules to check functions."""

    def _rule(self, rule_id: str, check_name: str, args: dict | None = None) -> Rule:
        return Rule(
            id=rule_id,
            title=f"Rule {rule_id}",
            category=Category.STRUCTURE,
            type=RuleType.MECHANICAL,
            severity=Severity.CRITICAL,
            match=FileMatch(),
            checks=[
                Check(
                    id=f"{rule_id.replace(':', '.')}.check",
                    type="mechanical",
                    check=check_name,
                    args=args,
                ),
            ],
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_passing_check_no_violations(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("# Hello")
        rules = {"CORE:S:0001": self._rule("CORE:S:0001", "file_exists")}
        classified = _cf(tmp_path, "CLAUDE.md")
        violations = run_mechanical_checks(
            RunContext(),
            rules,
            tmp_path,
            classified,
            exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
        )
        assert len(violations) == 0

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_failing_check_produces_violation(self, tmp_path: Path) -> None:
        rules = {"CORE:S:0001": self._rule("CORE:S:0001", "file_exists")}
        classified = _cf(tmp_path, "CLAUDE.md")
        violations = run_mechanical_checks(
            RunContext(),
            rules,
            tmp_path,
            classified,
            exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
        )
        assert len(violations) == 1
        assert violations[0].rule_id == "CORE:S:0001"
        assert violations[0].severity == Severity.CRITICAL
        assert violations[0].check_id == "CORE.S.0001.check"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_multiple_rules(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("# Hello")
        # file_exists passes, git_tracked fails (no .git)
        rules = {
            "CORE:S:0001": self._rule("CORE:S:0001", "file_exists"),
            "CORE:S:0004": self._rule("CORE:S:0004", "git_tracked"),
        }
        classified = _cf(tmp_path, "CLAUDE.md")
        violations = run_mechanical_checks(
            RunContext(),
            rules,
            tmp_path,
            classified,
            exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
        )
        assert len(violations) == 1
        assert violations[0].rule_id == "CORE:S:0004"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_check_location_overrides_rule_location(self, tmp_path: Path) -> None:
        """Size checks should use the violating file's path, not the rule-level location."""
        (tmp_path / "CLAUDE.md").write_text("short")
        sub = tmp_path / ".claude" / "rules"
        sub.mkdir(parents=True)
        (sub / "big.md").write_text("\n".join(f"line{i}" for i in range(50)))
        rules = {"CORE:S:0005": self._rule("CORE:S:0005", "line_count", {"max": 10})}
        classified = _cf_mixed(
            tmp_path,
            ("CLAUDE.md", "main"),
            (".claude/rules/big.md", "rules"),
        )
        violations = run_mechanical_checks(
            RunContext(),
            rules,
            tmp_path,
            classified,
            exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
        )
        assert len(violations) == 1
        assert violations[0].location == ".claude/rules/big.md:0"


class TestSkillEntrypointPresent:
    """skill_entrypoint_present flags skill directories lacking a SKILL.md."""

    def _make_skill(self, root: Path, name: str, entry: str = "SKILL.md") -> Path:
        d = root / ".claude" / "skills" / name
        d.mkdir(parents=True)
        (d / entry).write_text("# skill\n")
        return d / entry

    def _classified_alpha(self, root: Path) -> list[ClassifiedFile]:
        alpha = root / ".claude" / "skills" / "alpha"
        props: dict[str, str | list[str]] = {"skill": str(alpha), "skill_entry_patterns": [".claude/skills/*/SKILL.md"]}
        return [ClassifiedFile(path=alpha / "SKILL.md", file_type="skills", properties=props)]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_skipped_when_scoped(self, tmp_path: Path) -> None:
        """As a project-aggregate check it is skipped under a scoped run."""
        self._make_skill(tmp_path, "alpha")
        broken = tmp_path / ".claude" / "skills" / "broken"
        broken.mkdir(parents=True)
        (broken / "notes.md").write_text("x\n")
        rule = Rule(
            id="CORE:S:0015",
            title="Skill Entry Point Present",
            category=Category.STRUCTURE,
            type=RuleType.MECHANICAL,
            severity=Severity.MEDIUM,
            match=FileMatch(type="skills"),
            checks=[
                Check(
                    id="CORE.S.0015.entrypoint",
                    type="mechanical",
                    check="skill_entrypoint_present",
                    project_scope="aggregate",
                )
            ],
        )
        classified = self._classified_alpha(tmp_path)
        rules = {"CORE:S:0015": rule}
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=False,
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 1
        )
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=True,
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 0
        )


class TestScopedProjectChecks:
    """Project-aggregate checks are skipped under a targeted (scoped) run."""

    def _rule(self, rule_id: str, check_name: str, args: dict, project_scope: str = "") -> Rule:
        return Rule(
            id=rule_id,
            title=f"Rule {rule_id}",
            category=Category.STRUCTURE,
            type=RuleType.MECHANICAL,
            severity=Severity.CRITICAL,
            match=FileMatch(),
            checks=[
                Check(
                    id=f"{rule_id.replace(':', '.')}.check",
                    type="mechanical",
                    check=check_name,
                    args=args,
                    project_scope=project_scope,
                )
            ],
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_count_fires_unscoped_skipped_scoped(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("# Hello")
        rules = {"CORE:S:0010": self._rule("CORE:S:0010", "file_count", {"min": 2}, project_scope="aggregate")}
        classified = _cf(tmp_path, "CLAUDE.md")  # single file → count 1 < min 2
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=False,
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 1
        )
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=True,
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 0
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_once_per_project_check_is_kept_under_a_scoped_run(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("# Hello")
        rules = {"CORE:G:0001": self._rule("CORE:G:0001", "git_tracked", {}, project_scope="once")}
        classified = _cf(tmp_path, "CLAUDE.md")
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=True,
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 1
        )
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=True,
                    project_checks="defer",
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 0
        )
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=True,
                    project_checks="only",
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 1
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_aggregate_byte_size_fires_unscoped_skipped_scoped(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("this content is well over five bytes")
        rules = {"CORE:E:0001": self._rule("CORE:E:0001", "aggregate_byte_size", {"max": 5}, project_scope="aggregate")}
        classified = _cf(tmp_path, "CLAUDE.md")
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=False,
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 1
        )
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=True,
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 0
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_aggregate_byte_size_excludes_recalled_memory_entries(self, tmp_path: Path) -> None:
        """Recalled memory siblings (on_demand) don't count toward total instruction size."""
        (tmp_path / "MEMORY.md").write_text("idx")  # 3 bytes — eager index, counted
        (tmp_path / "entry.md").write_text("x" * 100)  # recalled sibling, excluded
        rules = {"CORE:E:0001": self._rule("CORE:E:0001", "aggregate_byte_size", {"max": 50})}
        classified = [
            ClassifiedFile(path=tmp_path / "MEMORY.md", file_type="memory", properties={"loading": "session_start"}),
            ClassifiedFile(path=tmp_path / "entry.md", file_type="memory", properties={"loading": "on_demand"}),
        ]
        # The 100-byte sibling is excluded → only the 3-byte index counts → under max.
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=False,
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 0
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_aggregate_byte_size_counts_memory_index(self, tmp_path: Path) -> None:
        """The eager MEMORY.md index is still counted — only recalled siblings are dropped."""
        (tmp_path / "MEMORY.md").write_text("x" * 100)  # eager index, over max
        rules = {"CORE:E:0001": self._rule("CORE:E:0001", "aggregate_byte_size", {"max": 5})}
        classified = [
            ClassifiedFile(path=tmp_path / "MEMORY.md", file_type="memory", properties={"loading": "session_start"}),
        ]
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=False,
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 1
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_aggregate_byte_size_counts_skill_metadata_not_body(self, tmp_path: Path) -> None:
        """on_invocation surfaces (skills/agents) contribute only name+description, not the body."""
        skill = tmp_path / "SKILL.md"
        skill.write_text("---\nname: x\ndescription: short\n---\n" + ("BODY " * 1000))
        rules = {"CORE:E:0001": self._rule("CORE:E:0001", "aggregate_byte_size", {"max": 100})}
        classified = [ClassifiedFile(path=skill, file_type="skills", properties={"loading": "on_invocation"})]
        # name(1) + description(5) = 6 bytes counted; the large body is ignored → under max.
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=False,
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 0
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_aggregate_byte_size_excludes_on_demand_surfaces(self, tmp_path: Path) -> None:
        """on_demand surfaces (e.g. .claude/rules) don't count toward the one-round footprint."""
        rule_file = tmp_path / "rule.md"
        rule_file.write_text("x" * 500)
        rules = {"CORE:E:0001": self._rule("CORE:E:0001", "aggregate_byte_size", {"max": 100})}
        classified = [ClassifiedFile(path=rule_file, file_type="rules", properties={"loading": "on_demand"})]
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=False,
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 0
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_non_aggregate_check_runs_when_scoped(self, tmp_path: Path) -> None:
        """A scoped run still evaluates per-file checks (only aggregates are skipped)."""
        rules = {"CORE:S:0001": self._rule("CORE:S:0001", "file_exists", {})}
        classified = _cf(tmp_path, "CLAUDE.md")  # file does not exist on disk
        assert (
            len(
                run_mechanical_checks(
                    RunContext(),
                    rules,
                    tmp_path,
                    classified,
                    scoped=True,
                    exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
                )
            )
            == 1
        )


class TestSafeFloat:
    """Tests for _safe_float type coercion helper."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_string_number(self) -> None:
        assert _safe_float("100") == 100.0

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_int_value(self) -> None:
        assert _safe_float(42) == 42.0

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_float_value(self) -> None:
        assert _safe_float(3.14) == 3.14

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_invalid_string_returns_default(self) -> None:
        assert _safe_float("invalid") == float("inf")

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_invalid_string_custom_default(self) -> None:
        assert _safe_float("abc", 0.0) == 0.0

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_none_returns_default(self) -> None:
        assert _safe_float(None) == float("inf")

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_none_custom_default(self) -> None:
        assert _safe_float(None, 0.0) == 0.0


class TestResolveLocationMainFile:
    """Tests for resolve_location using classified files."""

    def _rule_with_match(self, match: FileMatch | None) -> Rule:
        return Rule(
            id="CORE:C:0001",
            title="Test rule",
            category=Category.COHERENCE,
            type=RuleType.MECHANICAL,
            match=match,
            checks=[],
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_prefers_main_classified_file(self, tmp_path: Path) -> None:
        rule = self._rule_with_match(FileMatch())  # match-all
        classified = _cf_mixed(
            tmp_path,
            (".claude/skills/integrations/SKILL.md", "skills"),
            ("CLAUDE.md", "main"),
        )
        assert resolve_location(RunContext().home().anchors(tmp_path), rule.match, classified) == "CLAUDE.md:0"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_prefers_main_for_main_match(self, tmp_path: Path) -> None:
        rule = self._rule_with_match(FileMatch(type="main"))
        classified = _cf_mixed(
            tmp_path,
            (".claude/skills/SKILL.md", "skills"),
            ("CLAUDE.md", "main"),
        )
        assert resolve_location(RunContext().home().anchors(tmp_path), rule.match, classified) == "CLAUDE.md:0"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_falls_back_without_main(self, tmp_path: Path) -> None:
        rule = self._rule_with_match(FileMatch())  # match-all
        classified = _cf_mixed(
            tmp_path,
            (".claude/skills/SKILL.md", "skills"),
            (".claude/rules/foo.md", "rules"),
        )
        # No main type — falls back to the first classified file under the project
        assert resolve_location(RunContext().home().anchors(tmp_path), rule.match, classified) == (
            ".claude/skills/SKILL.md:0"
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_match_returns_dot(self) -> None:
        rule = self._rule_with_match(None)
        classified = _cf(Path("/tmp"), "CLAUDE.md")
        assert resolve_location(RunContext().home().anchors(Path("/tmp")), rule.match, classified) == ".:0"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_config_type_resolves_to_settings(self, tmp_path: Path) -> None:
        rule = self._rule_with_match(FileMatch(type="config"))
        classified = _cf_mixed(
            tmp_path,
            (".claude/settings.json", "config"),
            ("CLAUDE.md", "main"),
        )
        assert resolve_location(RunContext().home().anchors(tmp_path), rule.match, classified) == (
            ".claude/settings.json:0"
        )


# ---------------------------------------------------------------------------
# count_at_most, count_at_least, check_import_targets_exist,
# filename_matches_pattern
# ---------------------------------------------------------------------------


class TestFileAbsent:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_glob_pattern_match_fails(self, tmp_path: Path) -> None:
        (tmp_path / "package-lock.json").write_text("{}")
        result = file_absent(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "**/*.json"}), [])
        assert not result.passed


class TestMatchTypeScoping:
    """Checks respect rule.match.type via injected _match_type arg."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_absent_scoped_ignores_root_readme(self, tmp_path: Path) -> None:
        """Bug fix: CORE:S:0035 — README.md at root should not trigger file_absent in skills."""
        (tmp_path / "README.md").write_text("# Project readme")
        skills = tmp_path / ".claude" / "skills" / "test-skill"
        skills.mkdir(parents=True)
        (skills / "SKILL.md").write_text("# Skill")
        args = {"pattern": "README.md", "_match_type": "skills"}
        classified = [ClassifiedFile(path=skills / "SKILL.md", file_type="skills")]
        result = file_absent(RunContext(), tmp_path, with_run_exclusions(tmp_path, args), classified)
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_absent_scoped_catches_readme_in_skills(self, tmp_path: Path) -> None:
        """file_absent with scope detects README.md inside skills directory."""
        skills = tmp_path / ".claude" / "skills" / "test-skill"
        skills.mkdir(parents=True)
        (skills / "SKILL.md").write_text("# Skill")
        (skills / "README.md").write_text("# Bad")
        args = {"pattern": "README.md", "_match_type": "skills"}
        classified = [ClassifiedFile(path=skills / "SKILL.md", file_type="skills")]
        result = file_absent(RunContext(), tmp_path, with_run_exclusions(tmp_path, args), classified)
        assert not result.passed
        assert "README.md" in result.message

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_absent_scoped_catches_nested_readme_in_skill(self, tmp_path: Path) -> None:
        """A README.md nested below a skill folder is found by the scoped search."""
        skill = tmp_path / ".claude" / "skills" / "foo"
        (skill / "docs").mkdir(parents=True)
        (skill / "SKILL.md").write_text("# Skill")
        (skill / "docs" / "README.md").write_text("# Bad")
        args = {"pattern": "README.md", "_match_type": "skills"}
        classified = [ClassifiedFile(path=skill / "SKILL.md", file_type="skills")]
        result = file_absent(RunContext(), tmp_path, with_run_exclusions(tmp_path, args), classified)
        assert not result.passed
        assert result.message == "Forbidden file exists: .claude/skills/foo/docs/README.md"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_absent_list_match_type_resolves_scope_deterministically(self, tmp_path: Path) -> None:
        """With classified files of BOTH listed types, the scope dir must resolve to the
        alphabetically-first type (`config` before `hooks`) regardless of the order the
        files appear in `classified_files` — not "whichever file happened to be first"."""
        config_dir = tmp_path / "config-area"
        config_dir.mkdir()
        (config_dir / "settings.md").write_text("# Settings")
        hooks_dir = tmp_path / "hooks-area"
        hooks_dir.mkdir()
        (hooks_dir / "forbidden.md").write_text("# Bad")
        args = {"pattern": "forbidden.md", "_match_type": ["config", "hooks"]}

        # hooks classified file listed FIRST — scope must still anchor on `config`
        # (sorted-first), not the discovery-order-first `hooks` entry.
        classified = [
            ClassifiedFile(path=hooks_dir / "forbidden.md", file_type="hooks"),
            ClassifiedFile(path=config_dir / "settings.md", file_type="config"),
        ]
        result = file_absent(RunContext(), tmp_path, with_run_exclusions(tmp_path, args), classified)
        # The forbidden file lives under hooks-area, which is out of the config-anchored
        # scope, so it is not found — passed is True precisely because scope resolution
        # is deterministic (config) rather than accidental (hooks).
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_explicit_path_intersects_classified(self, tmp_path: Path) -> None:
        """Explicit args.path narrows within classified files, never widens past them.

        Pre-0.5.11 the path arg overrode classified, which let cross-file
        findings (e.g. broken links in `CLAUDE.md`) leak into targeted
        `ails check agent:<name>` reports. Intersection is the corrected
        contract: the path glob is a filter applied within the rule-matched
        / capability-narrowed set, not a way around it.
        """
        claude = tmp_path / "CLAUDE.md"
        claude.write_text("# Main")
        (tmp_path / "docs").mkdir()
        notes = tmp_path / "docs" / "notes.md"
        notes.write_text("# Notes")

        # Only CLAUDE.md is in scope (classified) → docs/notes.md must NOT
        # surface even though the path glob matches it.
        classified = _cf(tmp_path, "CLAUDE.md")
        args = {"pattern": r"^CLAUDE\.md$", "path": "docs/**/*.md"}
        result = filename_matches_pattern(RunContext(), tmp_path, with_run_exclusions(tmp_path, args), classified)
        assert result.passed

        # When notes.md is also classified, the path glob narrows to it.
        classified_both = _cf_mixed(
            tmp_path,
            ("CLAUDE.md", "main"),
            ("docs/notes.md", "generic"),
        )
        result_both = filename_matches_pattern(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, args), classified_both
        )
        assert not result_both.passed
        assert result_both.occurrences is not None
        assert any("notes.md" in msg for _loc, msg in result_both.occurrences)


class TestScopeDirFromGlob:
    """Unit tests for _scope_dir_from_glob helper."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_skills_dir_glob(self) -> None:
        assert _scope_dir_from_glob(".claude/skills/**/*.md") == ".claude/skills"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_wildcard_at_start(self) -> None:
        assert _scope_dir_from_glob("**/CLAUDE.md") == ""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_glob(self) -> None:
        assert _scope_dir_from_glob("docs/README.md") == "docs/README.md"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_single_dir(self) -> None:
        assert _scope_dir_from_glob("src/*.py") == "src"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty(self) -> None:
        assert _scope_dir_from_glob("") == ""


class TestAliases:
    """Signal catalog aliases map to existing probes."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_glob_match_is_file_exists(self) -> None:
        assert MECHANICAL_CHECKS["glob_match"] is MECHANICAL_CHECKS["file_exists"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_max_line_count_is_line_count(self) -> None:
        assert MECHANICAL_CHECKS["max_line_count"] is MECHANICAL_CHECKS["line_count"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_glob_count_is_file_count(self) -> None:
        assert MECHANICAL_CHECKS["glob_count"] is MECHANICAL_CHECKS["file_count"]
