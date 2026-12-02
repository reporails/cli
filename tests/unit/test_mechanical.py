"""Unit tests for the mechanical check runner."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import load_run_exclusions
from reporails_cli.core.lint.mechanical.checks import (
    _safe_float,
)
from reporails_cli.core.lint.mechanical.checks_absent import _scope_dir_from_glob
from reporails_cli.core.lint.mechanical.runner import (
    run_mechanical_checks,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import Category, Check, ClassifiedFile, FileMatch, Rule, RuleType, Severity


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


# ---------------------------------------------------------------------------
# count_at_most, count_at_least, check_import_targets_exist,
# filename_matches_pattern
# ---------------------------------------------------------------------------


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
