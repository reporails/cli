"""Unit tests for the mechanical check runner."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.mechanical.checks_absent import file_absent
from reporails_cli.core.lint.mechanical.checks_advanced import (
    filename_matches_pattern,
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
