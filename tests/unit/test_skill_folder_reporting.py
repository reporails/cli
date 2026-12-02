"""A skill's whole folder is one item in the reports: its files group, count and score together."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.discovery.file_tags import agent_surface_tables
from reporails_cli.core.mapper.skills import record_skills
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FindingItem
from reporails_cli.core.platform.dto.ruleset import FileRecord, RulesetMap

_HOME = Path("/home/user")


def _tables():
    return agent_surface_tables(RunContext())


def _rec(root: Path, rel: str, type_: str = "skills", agent: str = "claude") -> FileRecord:
    return FileRecord(path=(root / rel).as_posix(), content_hash=f"sha256:{rel}", type=type_, agent=agent)


def _raw_map(*records: FileRecord) -> RulesetMap:
    return RulesetMap(
        schema_version="1", embedding_model="", generated_at="2026-01-01T00:00:00Z", files=records, atoms=()
    )


def _map(root: Path, *records: FileRecord, agents: tuple[str, ...] | None = None) -> RulesetMap:
    """A map with membership recorded for the run's agents (default: the records' own agents)."""
    rmap = _raw_map(*records)
    record_skills(rmap.files, agents if agents is not None else {r.agent for r in records}, root, RunContext())
    return rmap


def _skill(root: Path, base: str, *others: str, agent: str = "claude") -> list[FileRecord]:
    return [_rec(root, f"{base}/SKILL.md", agent=agent), *(_rec(root, f"{base}/{o}", agent=agent) for o in others)]


def _finding(rel: str) -> FindingItem:
    return FindingItem(file=rel, line=1, severity="warning", rule="CORE:S:0010", message="m")


def _state(rmap: RulesetMap, root: Path) -> dict[str, tuple[str, str]]:
    """Relative path -> (type, skill folder relative to root, "" for none)."""
    return {
        Path(r.path).relative_to(root).as_posix(): (
            r.type,
            Path(r.skill).relative_to(root).as_posix() if r.skill else "",
        )
        for r in rmap.files
    }


class TestSkillFolderFromDisk:
    @staticmethod
    def _disk(root: Path, *rels: str) -> None:
        for rel in rels:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text("# x\n")


class TestEntryOnlyRegexCheck:
    """`CORE:S:0018` (skill name in kebab-case) reads a skill's entry `SKILL.md` only."""

    _YML = Path(__file__).resolve().parents[2] / "framework/rules/core/skill-directory-kebab-case/checks.yml"

    def _run(self, root: Path, files: dict[str, str], *, recorded: bool) -> set[str]:
        from reporails_cli.core.lint.regex import run_checks
        from reporails_cli.core.mapper.skills import skill_entry_paths
        from reporails_cli.core.platform.dto.models import ClassifiedFile
        from tests.conftest import rules_from_checks

        classified = []
        for rel, name in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"---\nname: {name}\n---\n# Body\n")
            props: dict[str, str | list[str]] = {"skill": str(root / ".claude/skills/a")} if recorded else {}
            classified.append(ClassifiedFile(path=path, file_type="skills", properties=props))
        findings = run_checks(
            rules_from_checks([self._YML]),
            root,
            instruction_files=[cf.path for cf in classified],
            skill_entries=skill_entry_paths(classified),
            git_ignored=None,
            expand_user=RunContext().expand_user,
        )
        return {f.file for f in findings if f.rule == "CORE:S:0018"}


class TestSkillSlotFolders:
    """A direct subfolder of a one-level skills root is a slot a skill should fill."""

    @staticmethod
    def _tree(root: Path) -> RulesetMap:
        (root / ".claude/skills/good").mkdir(parents=True)
        (root / ".claude/skills/broken").mkdir()
        (root / ".claude/skills/.hidden").mkdir()
        (root / ".claude/skills/good/SKILL.md").write_text("x")
        (root / ".claude/skills/broken/notes.md").write_text("x")
        return _map(root, *_skill(root, ".claude/skills/good"), _rec(root, ".claude/skills/broken/notes.md"))
