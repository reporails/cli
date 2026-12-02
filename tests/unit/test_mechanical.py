"""Unit tests for the mechanical check runner."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import load_run_exclusions, parse_run_exclusions
from reporails_cli.core.lint.mechanical.checks import (
    _safe_float,
    byte_size,
    directory_contains,
    directory_exists,
    file_count,
    file_exists,
    git_tracked,
    line_count,
)
from reporails_cli.core.lint.mechanical.checks_absent import _scope_dir_from_glob, content_absent, file_absent
from reporails_cli.core.lint.mechanical.checks_advanced import (
    count_at_least,
    count_at_most,
    extract_imports,
    filename_matches_pattern,
    skill_entrypoint_present,
)
from reporails_cli.core.lint.mechanical.checks_links import check_import_targets_exist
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


class TestFileExists:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_found(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("# Hello")
        result = file_exists(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), _cf(tmp_path, "CLAUDE.md"))
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_not_found(self, tmp_path: Path) -> None:
        result = file_exists(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), _cf(tmp_path, "CLAUDE.md"))
        assert not result.passed


class TestDirectoryExists:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_exists(self, tmp_path: Path) -> None:
        (tmp_path / ".claude" / "rules").mkdir(parents=True)
        result = directory_exists(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"path": ".claude/rules"}), [])
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_missing(self, tmp_path: Path) -> None:
        result = directory_exists(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"path": ".claude/rules"}), [])
        assert not result.passed


class TestDirectoryContains:
    """`directory_contains` — verdict + the min-count boundary.

    Mutation-derived: with no direct coverage, injecting `passed=False -> True`
    on the not-found/too-few branches and `>= -> >` on the count boundary all
    SURVIVED the suite. These assert the verdict each mutant flips, so each one
    reddens the moment its bug returns.
    """

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_missing_directory_fails(self, tmp_path: Path) -> None:
        result = directory_contains(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"path": "rules", "min": 1}), []
        )
        assert not result.passed  # kills `passed=False -> True` on the not-found branch

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_enough_files_passes(self, tmp_path: Path) -> None:
        d = tmp_path / "rules"
        d.mkdir()
        (d / "a.md").write_text("x")
        (d / "b.md").write_text("y")
        result = directory_contains(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"path": "rules", "pattern": "*.md", "min": 2}), []
        )
        assert result.passed  # kills `passed=True -> False` on the satisfied branch

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_too_few_files_fails(self, tmp_path: Path) -> None:
        d = tmp_path / "rules"
        d.mkdir()
        (d / "a.md").write_text("x")
        result = directory_contains(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"path": "rules", "pattern": "*.md", "min": 2}), []
        )
        assert not result.passed  # kills `passed=False -> True` on the too-few branch

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_exact_min_count_passes(self, tmp_path: Path) -> None:
        d = tmp_path / "rules"
        d.mkdir()
        (d / "a.md").write_text("x")
        result = directory_contains(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"path": "rules", "pattern": "*.md", "min": 1}), []
        )
        assert result.passed  # kills the off-by-one `len(matches) >= min_count -> >`


class TestFileCountBounds:
    """`file_count` — the `min <= count <= max` boundary, both edges.

    Mutation-derived: the boundary had no direct coverage (only scoping did), so
    `<= -> <` on either edge SURVIVED. The at-min and at-max tests kill both.
    """

    @staticmethod
    def _two_real_files(tmp_path: Path) -> list[ClassifiedFile]:
        # file_count counts only files that exist on disk (_get_counted_files).
        (tmp_path / "a.md").write_text("x")
        (tmp_path / "b.md").write_text("y")
        return _cf(tmp_path, "a.md", "b.md")

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_count_at_min_boundary_passes(self, tmp_path: Path) -> None:
        result = file_count(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"min": 2, "max": 5}), self._two_real_files(tmp_path)
        )
        assert result.passed  # kills `min_count <= count -> <`

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_count_at_max_boundary_passes(self, tmp_path: Path) -> None:
        result = file_count(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"min": 1, "max": 2}), self._two_real_files(tmp_path)
        )
        assert result.passed  # kills `count <= max_count -> <`

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_below_min_fails(self, tmp_path: Path) -> None:
        result = file_count(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"min": 3, "max": 5}), self._two_real_files(tmp_path)
        )
        assert not result.passed  # kills `passed=True -> False` when out of bounds


class TestGitTracked:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_git_dir_present(self, tmp_path: Path) -> None:
        (tmp_path / ".git").mkdir()
        result = git_tracked(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), [])
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_git(self, tmp_path: Path) -> None:
        result = git_tracked(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), [])
        assert not result.passed


class TestLineCount:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_within_bounds(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("line1\nline2\nline3\n")
        result = line_count(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"max": 10}), _cf(tmp_path, "CLAUDE.md")
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_exceeds_max(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("\n".join(f"line{i}" for i in range(50)))
        result = line_count(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"max": 10}), _cf(tmp_path, "CLAUDE.md")
        )
        assert not result.passed
        assert result.location == "CLAUDE.md:0"


class TestByteSize:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_within_bounds(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("small")
        result = byte_size(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"max": 1000}), _cf(tmp_path, "CLAUDE.md")
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_exceeds_max(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("x" * 1000)
        result = byte_size(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"max": 100}), _cf(tmp_path, "CLAUDE.md")
        )
        assert not result.passed
        assert result.location == "CLAUDE.md:0"


class TestContentAbsent:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_pattern_absent(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("# Hello")
        result = content_absent(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "FORBIDDEN"}), _cf(tmp_path, "CLAUDE.md")
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_pattern_present(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("# FORBIDDEN content here")
        result = content_absent(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "FORBIDDEN"}), _cf(tmp_path, "CLAUDE.md")
        )
        assert not result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_invalid_regex_returns_failure(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("# Hello")
        result = content_absent(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "[invalid"}), _cf(tmp_path, "CLAUDE.md")
        )
        assert not result.passed
        assert "invalid regex" in result.message


class TestContentAbsentMultiFile:
    """content_absent scanning across multiple instruction files."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_pattern_found_in_one_of_two_files(self, tmp_path: Path) -> None:
        """Fails when forbidden pattern appears in any file."""
        (tmp_path / "CLAUDE.md").write_text("# Clean content")
        sub = tmp_path / ".claude" / "rules"
        sub.mkdir(parents=True)
        (sub / "bad.md").write_text("# Has FORBIDDEN pattern")
        classified = _cf_mixed(
            tmp_path,
            ("CLAUDE.md", "main"),
            (".claude/rules/bad.md", "rules"),
        )
        result = content_absent(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "FORBIDDEN"}), classified
        )
        assert not result.passed
        assert "bad.md" in result.message

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_pattern_absent_in_all_files(self, tmp_path: Path) -> None:
        """Passes when forbidden pattern absent from all files."""
        (tmp_path / "CLAUDE.md").write_text("# Clean")
        sub = tmp_path / ".claude" / "rules"
        sub.mkdir(parents=True)
        (sub / "also_clean.md").write_text("# Also clean")
        classified = _cf_mixed(
            tmp_path,
            ("CLAUDE.md", "main"),
            (".claude/rules/also_clean.md", "rules"),
        )
        result = content_absent(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "FORBIDDEN"}), classified
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_pattern_found_in_all_files(self, tmp_path: Path) -> None:
        """Fails on first match (short-circuit) when all files contain pattern."""
        (tmp_path / "CLAUDE.md").write_text("# Has FORBIDDEN")
        sub = tmp_path / ".claude" / "rules"
        sub.mkdir(parents=True)
        (sub / "also_bad.md").write_text("# Also FORBIDDEN")
        classified = _cf_mixed(
            tmp_path,
            ("CLAUDE.md", "main"),
            (".claude/rules/also_bad.md", "rules"),
        )
        result = content_absent(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "FORBIDDEN"}), classified
        )
        assert not result.passed
        assert "CLAUDE.md" in result.message

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_regex_pattern_across_files(self, tmp_path: Path) -> None:
        """Regex pattern (not just literal) works across multiple files."""
        (tmp_path / "CLAUDE.md").write_text("# Section\nAll fine here.")
        sub = tmp_path / ".claude" / "rules"
        sub.mkdir(parents=True)
        (sub / "risky.md").write_text("# Rules\napi_key = sk-12345")
        classified = _cf_mixed(
            tmp_path,
            ("CLAUDE.md", "main"),
            (".claude/rules/risky.md", "rules"),
        )
        result = content_absent(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": r"api_key\s*=\s*\S+"}), classified
        )
        assert not result.passed
        assert "risky.md" in result.message

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty_files_pass(self, tmp_path: Path) -> None:
        """Empty instruction files pass content_absent (no content to match)."""
        (tmp_path / "CLAUDE.md").write_text("")
        (tmp_path / "AGENTS.md").write_text("")
        classified = _cf(tmp_path, "CLAUDE.md", "AGENTS.md")
        result = content_absent(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "anything"}), classified
        )
        assert result.passed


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
    def test_unknown_check_skipped(self, tmp_path: Path) -> None:
        rules = {"CORE:S:0001": self._rule("CORE:S:0001", "nonexistent_check")}
        violations = run_mechanical_checks(
            RunContext(),
            rules,
            tmp_path,
            [],
            exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
        )
        assert len(violations) == 0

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
    def test_all_dirs_have_entrypoint_passes(self, tmp_path: Path) -> None:
        self._make_skill(tmp_path, "alpha")
        self._make_skill(tmp_path, "beta")
        classified = _cf(tmp_path, ".claude/skills/alpha/SKILL.md", ".claude/skills/beta/SKILL.md", file_type="skills")
        result = skill_entrypoint_present(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), classified)
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.parametrize(
        ("left_out", "listed"),
        [([], True), (["nofile"], False), (["./.claude/skills/nofile"], False), (["other"], True)],
    )
    def test_a_skill_folder_the_run_leaves_out_is_not_listed_as_missing_its_entry(
        self, tmp_path: Path, left_out: list[str], listed: bool
    ) -> None:
        self._make_skill(tmp_path, "alpha")
        (tmp_path / ".claude" / "skills" / "nofile").mkdir()
        args = {"_exclusions": parse_run_exclusions(tmp_path, left_out, ())}
        result = skill_entrypoint_present(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, args), self._classified_alpha(tmp_path)
        )
        assert result.passed is not listed
        assert ("nofile" in result.message) is listed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_missing_entrypoint_in_sibling_dir_fails(self, tmp_path: Path) -> None:
        self._make_skill(tmp_path, "alpha")  # real skill anchors the skills-root
        broken = tmp_path / ".claude" / "skills" / "broken"
        broken.mkdir(parents=True)
        (broken / "notes.md").write_text("no entry point here\n")
        # Only the real skill is discovered/classified; the broken sibling is found by enumeration.
        classified = self._classified_alpha(tmp_path)
        result = skill_entrypoint_present(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), classified)
        assert not result.passed
        assert ".claude/skills/broken" in result.message
        assert result.location == ".claude/skills/broken:0"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_skill_files_passes_vacuously(self, tmp_path: Path) -> None:
        result = skill_entrypoint_present(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), [])
        assert result.passed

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


class TestTypeSafetyInChecks:
    """Verify mechanical checks handle string args from YAML without crashing."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_byte_size_string_max(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("short")
        result = byte_size(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"max": "100"}), _cf(tmp_path, "CLAUDE.md")
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_byte_size_invalid_max(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("short")
        result = byte_size(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"max": "invalid"}), _cf(tmp_path, "CLAUDE.md")
        )
        # invalid → float("inf"), so any file passes
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_line_count_string_max(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("line1\nline2\n")
        result = line_count(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"max": "100"}), _cf(tmp_path, "CLAUDE.md")
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_line_count_invalid_max(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("line1\nline2\n")
        result = line_count(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"max": "invalid"}), _cf(tmp_path, "CLAUDE.md")
        )
        assert result.passed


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


class TestCountAtMost:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_within_threshold(self, tmp_path: Path) -> None:
        result = count_at_most(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"threshold": 3, "items": ["a", "b"]}), []
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_at_threshold(self, tmp_path: Path) -> None:
        result = count_at_most(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"threshold": 2, "items": ["a", "b"]}), []
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_exceeds_threshold(self, tmp_path: Path) -> None:
        result = count_at_most(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"threshold": 1, "items": ["a", "b", "c"]}), []
        )
        assert not result.passed
        assert "exceeds" in result.message

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty_list_passes(self, tmp_path: Path) -> None:
        result = count_at_most(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"threshold": 0}), [])
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_default_threshold_zero(self, tmp_path: Path) -> None:
        result = count_at_most(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"items": ["a"]}), [])
        assert not result.passed


class TestCountAtLeast:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_meets_minimum(self, tmp_path: Path) -> None:
        result = count_at_least(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"threshold": 2, "items": ["a", "b", "c"]}), []
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_at_minimum(self, tmp_path: Path) -> None:
        result = count_at_least(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"threshold": 2, "items": ["a", "b"]}), []
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_below_minimum(self, tmp_path: Path) -> None:
        result = count_at_least(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"threshold": 3, "items": ["a"]}), []
        )
        assert not result.passed
        assert "below" in result.message

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty_list_fails_default(self, tmp_path: Path) -> None:
        result = count_at_least(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), [])
        assert not result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_default_threshold_one(self, tmp_path: Path) -> None:
        result = count_at_least(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"items": ["a"]}), [])
        assert result.passed


class TestExtractImports:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_inline_code_decorator_not_an_import(self, tmp_path: Path) -> None:
        (tmp_path / "rules.md").write_text("Use `@pytest.mark.parametrize` when cases share the same shape.\n")
        result = extract_imports(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), _cf(tmp_path, "rules.md"))
        assert (result.annotations or {}).get("discovered_imports", []) == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_real_path_import_detected(self, tmp_path: Path) -> None:
        (tmp_path / "rules.md").write_text("See @docs/guide.md and @README for setup.\n")
        result = extract_imports(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), _cf(tmp_path, "rules.md"))
        assert result.annotations["discovered_imports"] == ["rules.md::docs/guide.md::1", "rules.md::README::1"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_email_not_an_import(self, tmp_path: Path) -> None:
        (tmp_path / "rules.md").write_text("Contact me@example.com for access.\n")
        result = extract_imports(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), _cf(tmp_path, "rules.md"))
        assert (result.annotations or {}).get("discovered_imports", []) == []


class TestCheckImportTargetsExist:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_all_imports_resolve(self, tmp_path: Path) -> None:
        (tmp_path / "rules.md").write_text("# Rules")
        (tmp_path / "config.md").write_text("# Config")
        entries = ["CLAUDE.md::rules.md::1", "CLAUDE.md::config.md::2"]
        result = check_import_targets_exist(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"discovered_imports": entries}), []
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_missing_import(self, tmp_path: Path) -> None:
        (tmp_path / "rules.md").write_text("# Rules")
        entries = ["CLAUDE.md::rules.md::1", "CLAUDE.md::missing.md::3"]
        result = check_import_targets_exist(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"discovered_imports": entries}), []
        )
        assert not result.passed
        assert result.occurrences == [("CLAUDE.md:3", "Unresolved imports: missing.md")]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_nested_relative_import_resolves_against_its_file(self, tmp_path: Path) -> None:
        (tmp_path / "docs").mkdir()
        (tmp_path / "docs" / "CLAUDE.md").write_text("See @setup.md\n")
        (tmp_path / "docs" / "setup.md").write_text("# Setup")
        found = extract_imports(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), _cf(tmp_path, "docs/CLAUDE.md")
        )
        result = check_import_targets_exist(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, found.annotations), []
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_root_import_with_subfolder_path_passes(self, tmp_path: Path) -> None:
        (tmp_path / "docs").mkdir()
        (tmp_path / "docs" / "a.md").write_text("# A")
        (tmp_path / "CLAUDE.md").write_text("See @docs/a.md\n")
        found = extract_imports(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), _cf(tmp_path, "CLAUDE.md"))
        assert check_import_targets_exist(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, found.annotations), []
        ).passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_broken_import_is_located_on_the_skill_file(self, tmp_path: Path) -> None:
        skill = tmp_path / ".claude" / "skills" / "s"
        skill.mkdir(parents=True)
        (skill / "SKILL.md").write_text("# S\n\nSee @missing.md\n")
        (tmp_path / "CLAUDE.md").write_text("# Project\n")
        found = extract_imports(
            RunContext(),
            tmp_path,
            with_run_exclusions(tmp_path, {}),
            _cf(tmp_path, "CLAUDE.md", ".claude/skills/s/SKILL.md"),
        )
        result = check_import_targets_exist(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, found.annotations), []
        )
        assert not result.passed
        assert result.occurrences == [(".claude/skills/s/SKILL.md:3", "Unresolved imports: missing.md")]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_two_files_each_get_a_finding(self, tmp_path: Path) -> None:
        (tmp_path / "docs").mkdir()
        (tmp_path / "CLAUDE.md").write_text("@one.md\n")
        (tmp_path / "docs" / "CLAUDE.md").write_text("@two.md\n")
        found = extract_imports(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), _cf(tmp_path, "CLAUDE.md", "docs/CLAUDE.md")
        )
        result = check_import_targets_exist(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, found.annotations), []
        )
        assert result.occurrences == [
            ("CLAUDE.md:1", "Unresolved imports: one.md"),
            ("docs/CLAUDE.md:1", "Unresolved imports: two.md"),
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_outside_root_resolves_against_its_own_folder(self, tmp_path: Path) -> None:
        project = tmp_path / "project"
        outside = tmp_path / "outside"
        project.mkdir()
        outside.mkdir()
        doc = outside / "CLAUDE.md"
        doc.write_text("See @notes.md\n")
        classified = [ClassifiedFile(path=doc, file_type="main")]
        found = extract_imports(RunContext(), project, with_run_exclusions(project, {}), classified)
        assert check_import_targets_exist(
            RunContext(), project, with_run_exclusions(project, found.annotations), []
        ).occurrences == [(f"{doc}:1", "Unresolved imports: notes.md")]
        (outside / "notes.md").write_text("# Notes")
        assert check_import_targets_exist(
            RunContext(), project, with_run_exclusions(project, found.annotations), []
        ).passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_home_import_resolves_against_home(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        home = tmp_path / "home"
        home.mkdir()
        (home / "x.md").write_text("# X")
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        project = tmp_path / "project"
        project.mkdir()
        (project / "CLAUDE.md").write_text("See @~/x.md and @~/y.md\n")
        found = extract_imports(RunContext(), project, with_run_exclusions(project, {}), _cf(project, "CLAUDE.md"))
        result = check_import_targets_exist(RunContext(), project, with_run_exclusions(project, found.annotations), [])
        assert result.occurrences == [("CLAUDE.md:1", "Unresolved imports: ~/y.md")]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_empty_imports_pass(self, tmp_path: Path) -> None:
        result = check_import_targets_exist(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), [])
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_metadata_key_pass(self, tmp_path: Path) -> None:
        result = check_import_targets_exist(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"threshold": 5}), [])
        assert result.passed


class TestFilenameMatchesPattern:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_matches(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("# Hello")
        result = filename_matches_pattern(
            RunContext(),
            tmp_path,
            with_run_exclusions(tmp_path, {"pattern": r"^[A-Z]+\.md$"}),
            _cf(tmp_path, "CLAUDE.md"),
        )
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_match(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("# Hello")
        result = filename_matches_pattern(
            RunContext(),
            tmp_path,
            with_run_exclusions(tmp_path, {"pattern": r"^[a-z]+\.md$"}),
            _cf(tmp_path, "CLAUDE.md"),
        )
        assert not result.passed
        assert "do not match" in result.message
        assert result.occurrences is not None
        assert "CLAUDE.md" in result.occurrences[0][1]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_pattern_fails(self, tmp_path: Path) -> None:
        result = filename_matches_pattern(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), _cf(tmp_path, "CLAUDE.md")
        )
        assert not result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_invalid_regex_fails(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("# Hello")
        result = filename_matches_pattern(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "[invalid"}), _cf(tmp_path, "CLAUDE.md")
        )
        assert not result.passed
        assert "invalid regex" in result.message


class TestFileAbsent:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_not_present_passes(self, tmp_path: Path) -> None:
        result = file_absent(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "README.md"}), [])
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_present_fails(self, tmp_path: Path) -> None:
        (tmp_path / "README.md").write_text("# README")
        result = file_absent(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "README.md"}), [])
        assert not result.passed
        assert "Forbidden" in result.message

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_glob_pattern_no_match_passes(self, tmp_path: Path) -> None:
        result = file_absent(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "**/*.lock"}), [])
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_glob_pattern_match_fails(self, tmp_path: Path) -> None:
        (tmp_path / "package-lock.json").write_text("{}")
        result = file_absent(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "**/*.json"}), [])
        assert not result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_pattern_fails(self, tmp_path: Path) -> None:
        result = file_absent(RunContext(), tmp_path, with_run_exclusions(tmp_path, {}), [])
        assert not result.passed
        assert "no pattern" in result.message


class TestMatchTypeScoping:
    """Checks respect rule.match.type via injected _match_type arg."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_filename_matches_pattern_scoped_to_main_file(self, tmp_path: Path) -> None:
        """Bug fix: CORE:S:0004 — should only check main_instruction_file, not all files."""
        (tmp_path / "CLAUDE.md").write_text("# Main")
        (tmp_path / ".claude" / "rules").mkdir(parents=True)
        (tmp_path / ".claude" / "rules" / "core-rules.md").write_text("# Rules")
        classified = _cf_mixed(
            tmp_path,
            ("CLAUDE.md", "main"),
            (".claude/rules/core-rules.md", "rules"),
        )
        # With _match_type scoping to main, only CLAUDE.md is checked
        args = {"pattern": r"(?i)^(CLAUDE|AGENTS)\.md$", "_match_type": "main"}
        result = filename_matches_pattern(RunContext(), tmp_path, with_run_exclusions(tmp_path, args), classified)
        assert result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_filename_matches_pattern_unscoped_leaks(self, tmp_path: Path) -> None:
        """Without _match_type, filename_matches_pattern falls back to all classified files."""
        (tmp_path / "CLAUDE.md").write_text("# Main")
        (tmp_path / ".claude" / "rules").mkdir(parents=True)
        (tmp_path / ".claude" / "rules" / "core-rules.md").write_text("# Rules")
        classified = _cf_mixed(
            tmp_path,
            ("CLAUDE.md", "main"),
            (".claude/rules/core-rules.md", "rules"),
        )
        # Without _match_type, falls back to all classified files — core-rules.md fails regex
        args = {"pattern": r"(?i)^(CLAUDE|AGENTS)\.md$"}
        result = filename_matches_pattern(RunContext(), tmp_path, with_run_exclusions(tmp_path, args), classified)
        assert not result.passed
        assert result.occurrences is not None
        assert any("core-rules.md" in msg for _loc, msg in result.occurrences)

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
    def test_file_absent_unscoped_finds_root_readme(self, tmp_path: Path) -> None:
        """Without _match_type, file_absent searches from project root (original behavior)."""
        (tmp_path / "README.md").write_text("# Project")
        result = file_absent(RunContext(), tmp_path, with_run_exclusions(tmp_path, {"pattern": "README.md"}), [])
        assert not result.passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_file_absent_list_match_type_message_is_not_a_python_list_repr(self, tmp_path: Path) -> None:
        """Bug fix: a list-valued `_match_type` (`match: {type: [config, hooks]}`) with no
        classified files of either type must render `No config/hooks files classified`,
        never the Python list repr `No ['config', 'hooks'] files classified`."""
        args = {"pattern": "forbidden.md", "_match_type": ["config", "hooks"]}
        result = file_absent(RunContext(), tmp_path, with_run_exclusions(tmp_path, args), [])
        assert result.passed
        assert result.message == "No config/hooks files classified"
        assert "[" not in result.message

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
