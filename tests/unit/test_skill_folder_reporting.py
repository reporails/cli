"""A skill's whole folder is one item in the reports: its files group, count and score together."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.file_tags import agent_surface_tables
from reporails_cli.core.mapper.skills import record_skills
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FileAnalysis, FindingItem, QualityResult
from reporails_cli.core.platform.dto.platform import CombinedResult
from reporails_cli.core.platform.dto.ruleset import FileRecord, RulesetMap
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.formatters.text import display, file_groups, item_scorecard, scorecard
from reporails_cli.formatters.text.display_constants import file_type_summary, skill_lookup
from tests.fake_surfaces import surface_scores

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


class TestRecordSkills:
    @pytest.mark.unit
    @pytest.mark.subsys_map
    def test_a_skill_folder_that_is_also_a_plugin_keeps_its_agent_an_agent(self, tmp_path: Path) -> None:
        manifest = tmp_path / ".claude/skills/tool/.claude-plugin/plugin.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text("{}")
        recs = [
            *_skill(tmp_path, ".claude/skills/tool"),
            _rec(tmp_path, ".claude/skills/tool/agents/reviewer.md", "agents"),
        ]
        rmap = _map(tmp_path, *recs)
        assert skill_lookup(RunContext(), rmap, PathAnchors(tmp_path, (_HOME,))) == {
            ".claude/skills/tool/SKILL.md": ".claude/skills/tool"
        }
        surfaces = surface_scores(CombinedResult(quality=QualityResult()), tmp_path, _HOME, ruleset_map=rmap)
        assert {s.name: s.file_count for s in surfaces} == {"Skills": 1, "Agents": 1}


class TestSkillFolderCounting:
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_one_skill_of_three_files_and_an_agent(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        rmap = _map(
            tmp_path,
            *_skill(tmp_path, ".claude/skills/foo", "a.md", "b.md"),
            _rec(tmp_path, ".claude/agents/x.md", "agents"),
        )
        surfaces = surface_scores(CombinedResult(quality=QualityResult()), tmp_path, _HOME, ruleset_map=rmap)
        skills = next(s for s in surfaces if s.name == "Skills")
        assert (skills.item_count, skills.file_count) == (1, 3)
        scorecard._render_surface_health(surfaces)
        out = capsys.readouterr().out
        assert "Skills (1):" in out and "Skills (3)" not in out

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_supporting_file_findings_count_under_skills_surface(self, tmp_path: Path) -> None:
        rmap = _map(tmp_path, *_skill(tmp_path, ".claude/skills/foo", "ref.md"))
        result = CombinedResult(findings=(_finding(".claude/skills/foo/ref.md"),), quality=QualityResult())
        surfaces = surface_scores(result, tmp_path, _HOME, ruleset_map=rmap)
        assert [(s.name, s.finding_count) for s in surfaces] == [("Skills", 1)]

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    @pytest.mark.parametrize("file_type", ["referenced", "generic"])
    def test_a_supporting_file_also_linked_or_imported_stays_in_its_skill(self, tmp_path: Path, file_type: str) -> None:
        rmap = _map(tmp_path, *_skill(tmp_path, ".claude/skills/foo", "ref.md"))
        skill_of = skill_lookup(RunContext(), rmap, PathAnchors(tmp_path, (_HOME,)))
        rel = ".claude/skills/foo/ref.md"
        ft = {rel: file_type}
        result = CombinedResult(findings=(_finding(rel),), quality=QualityResult())
        groups = file_groups.build_file_groups(
            _tables(), result.findings, PathAnchors(tmp_path, (_HOME,)), file_type_by_path=ft, skill_of=skill_of
        )
        assert list(groups) == ["skills"]
        surfaces = surface_scores(result, tmp_path, _HOME, ruleset_map=rmap, file_type_by_path=ft)
        assert [(s.name, s.item_count, s.finding_count) for s in surfaces] == [("Skills", 1, 1)]
        assert file_type_summary(_tables(), {rel, ".claude/skills/foo/SKILL.md"}, skill_of, {}) == "1 skill"

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_item_bars_hidden_for_one_skill_shown_for_two(self, tmp_path: Path) -> None:
        for bases, shown in ((("foo",), False), (("foo", "bar"), True)):
            recs = [r for b in bases for r in _skill(tmp_path, f".claude/skills/{b}", "ref.md")]
            rmap = _map(tmp_path, *recs)
            analyses = tuple(FileAnalysis(file=r.path, display_score=7.0, stats={"atoms": 1}) for r in recs)
            result = CombinedResult(per_file_analysis=analyses, quality=QualityResult(display_score=7.0))
            with item_scorecard.console.capture() as cap:
                display._render_findings_and_scorecard(
                    RunContext(),
                    result,
                    rmap,
                    flags=display._TextRender(
                        ascii_mode=True, verbose=False, surface_tables=agent_surface_tables(RunContext())
                    ),
                    summary=display._SummaryInputs(scope=scorecard.ScopeInfo(), tier="free", elapsed_ms=0),
                    anchors=RunContext().home().anchors(tmp_path),
                    extras=display.TextExtras(file_type_by_path={}),
                    skill_of=skill_lookup(RunContext(), rmap, RunContext().home().anchors(tmp_path)),
                )
            assert ("foo:" in cap.get()) is shown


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
