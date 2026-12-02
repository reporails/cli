"""Unit tests for the mechanical check runner."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.platform.dto.models import Category, Check, ClassifiedFile, FileMatch, Rule, RuleType, Severity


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
