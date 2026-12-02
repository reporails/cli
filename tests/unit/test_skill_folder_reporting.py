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
from reporails_cli.formatters.text import display, file_groups, item_scorecard, scorecard, triage_view
from reporails_cli.formatters.text.display_constants import file_type_summary, skill_lookup
from reporails_cli.formatters.text.item_scorecard import _display_name_for_path
from reporails_cli.formatters.text.scorecard import _surface_key
from tests.fake_surfaces import item_scores, surface_scores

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
    def test_same_name_skills_in_different_agent_dirs_are_two_items_named_by_folder(self, tmp_path: Path) -> None:
        rmap = _map(
            tmp_path, *_skill(tmp_path, ".claude/skills/foo"), *_skill(tmp_path, ".agents/skills/foo", agent="codex")
        )
        surfaces = surface_scores(CombinedResult(quality=QualityResult()), tmp_path, _HOME, ruleset_map=rmap)
        assert surfaces[0].item_count == 2
        items = item_scores(CombinedResult(quality=QualityResult()), rmap, tmp_path, _HOME)
        assert sorted(it.name for it in items) == [".agents/skills/foo", ".claude/skills/foo"]

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_a_skill_md_the_agent_does_not_read_is_a_plain_file_not_a_skill(self, tmp_path: Path) -> None:
        rmap = _map(tmp_path, *_skill(tmp_path, ".claude/skills/group/child", "ref.md"))
        skill_of = skill_lookup(RunContext(), rmap, PathAnchors(tmp_path, (_HOME,)))
        rel = ".claude/skills/group/child/SKILL.md"
        assert skill_of == {}
        assert _surface_key(_tables(), rel, {}, skill_of) != "skills"
        assert file_groups.group_key(_tables(), rel, {}, PathAnchors(tmp_path, (_HOME,)), skill_of=skill_of) != "skills"
        assert "skill" not in file_type_summary(_tables(), {rel}, skill_of, {})
        assert _display_name_for_path(rel, skill_of) == rel
        surfaces = surface_scores(CombinedResult(quality=QualityResult()), tmp_path, _HOME, ruleset_map=rmap)
        assert all(s.name != "Skills" for s in surfaces)
        with triage_view.console.capture() as cap:
            triage_view.print_file_card(
                rel,
                [],
                triage_view.CardContext(
                    {},
                    False,
                    anchors=RunContext().home().anchors(tmp_path),
                    skill_of=skill_of,
                    run=RunContext(),
                    surface_tables=agent_surface_tables(RunContext()),
                ),
            )
        assert rel in cap.get().splitlines()[0]  # named by its project-relative path, as a skill would be by "child"

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_without_a_map_the_path_tag_decides(self, tmp_path: Path) -> None:
        rel = ".claude/skills/foo/SKILL.md"
        assert skill_lookup(RunContext(), None, PathAnchors(tmp_path, (_HOME,))) is None
        assert _surface_key(_tables(), rel, {}, None) == "skills"
        assert file_groups.group_key(_tables(), rel, {}, PathAnchors(tmp_path, (_HOME,)), skill_of=None) == "skills"
        assert file_type_summary(_tables(), {rel}, None, {}) == "1 skill"

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_a_docs_folder_skill_md_typed_generic_is_not_on_skills(self, tmp_path: Path) -> None:
        rmap = _map(tmp_path, _rec(tmp_path, "docs/skills/guide/SKILL.md", "generic", "generic"))
        skill_of = skill_lookup(RunContext(), rmap, PathAnchors(tmp_path, (_HOME,)))
        rel = "docs/skills/guide/SKILL.md"
        result = CombinedResult(findings=(_finding(rel),), quality=QualityResult())
        assert skill_of == {}
        assert all(s.name != "Skills" for s in surface_scores(result, tmp_path, _HOME, ruleset_map=rmap))
        groups = file_groups.build_file_groups(
            _tables(), result.findings, PathAnchors(tmp_path, (_HOME,)), file_type_by_path={}, skill_of=skill_of
        )
        assert list(groups) != ["skills"]
        assert "skill" not in file_type_summary(_tables(), {rel}, skill_of, {})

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
    def test_markdown_under_skills_dir_without_skill_md_is_not_a_skill(self, tmp_path: Path) -> None:
        rmap = _map(tmp_path, _rec(tmp_path, "docs/skills/guide/intro.md", "generic"))
        surfaces = surface_scores(CombinedResult(quality=QualityResult()), tmp_path, _HOME, ruleset_map=rmap)
        assert all(s.name != "Skills" for s in surfaces)

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_findings_in_supporting_files_group_under_skills(self, tmp_path: Path) -> None:
        rmap = _map(tmp_path, *_skill(tmp_path, ".claude/skills/foo", "ref.md"))
        groups = file_groups.build_file_groups(
            _tables(),
            (_finding(".claude/skills/foo/ref.md"),),
            PathAnchors(tmp_path, (_HOME,)),
            file_type_by_path={},
            skill_of=skill_lookup(RunContext(), rmap, PathAnchors(tmp_path, (_HOME,))),
        )
        assert list(groups) == ["skills"]

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_card_names_supporting_file_by_path_inside_skill(self, tmp_path: Path) -> None:
        manifest = tmp_path / "plugins/reporails/.claude-plugin/plugin.json"
        manifest.parent.mkdir(parents=True)
        manifest.write_text("{}")
        rmap = _map(tmp_path, *_skill(tmp_path, "plugins/reporails/skills/ails", "workflows/heal.md"))
        skill_of = skill_lookup(RunContext(), rmap, PathAnchors(tmp_path, (_HOME,)))
        assert skill_of
        for rel, expected in (
            ("plugins/reporails/skills/ails/workflows/heal.md", "ails/workflows/heal.md"),
            ("plugins/reporails/skills/ails/SKILL.md", "ails"),
        ):
            with triage_view.console.capture() as cap:
                triage_view.print_file_card(
                    rel,
                    [],
                    triage_view.CardContext(
                        {},
                        False,
                        anchors=RunContext().home().anchors(tmp_path),
                        skill_of=skill_of,
                        run=RunContext(),
                        surface_tables=agent_surface_tables(RunContext()),
                    ),
                )
            assert expected in cap.get().splitlines()[0]
            assert "ails/ails" not in cap.get()
        with triage_view.console.capture() as cap:  # a raw, absolute finding path names the file the same way
            absolute = (tmp_path / "plugins/reporails/skills/ails/workflows/heal.md").as_posix()
            triage_view.print_file_card(
                absolute,
                [],
                triage_view.CardContext(
                    {},
                    False,
                    anchors=RunContext().home().anchors(tmp_path),
                    skill_of=skill_of,
                    run=RunContext(),
                    surface_tables=agent_surface_tables(RunContext()),
                ),
            )
        assert "ails/workflows/heal.md" in cap.get().splitlines()[0]

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_a_skill_md_inside_a_skill_folder_is_named_by_its_path_not_as_the_skill(self, tmp_path: Path) -> None:
        rmap = _map(tmp_path, *_skill(tmp_path, ".claude/skills/tool"), *_skill(tmp_path, ".claude/skills/tool/inner"))
        skill_of = skill_lookup(RunContext(), rmap, PathAnchors(tmp_path, (_HOME,)))
        heads = {}
        for rel in (".claude/skills/tool/SKILL.md", ".claude/skills/tool/inner/SKILL.md"):
            with triage_view.console.capture() as cap:
                triage_view.print_file_card(
                    rel,
                    [],
                    triage_view.CardContext(
                        {},
                        False,
                        anchors=RunContext().home().anchors(tmp_path),
                        skill_of=skill_of,
                        run=RunContext(),
                        surface_tables=agent_surface_tables(RunContext()),
                    ),
                )
            heads[rel] = cap.get().splitlines()[0]
        assert "tool/inner/SKILL.md" in heads[".claude/skills/tool/inner/SKILL.md"]
        assert "tool/" not in heads[".claude/skills/tool/SKILL.md"]

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_file_type_summary_counts_a_skill_once(self, tmp_path: Path) -> None:
        rmap = _map(tmp_path, *_skill(tmp_path, ".claude/skills/foo", "a.md", "b.md"))
        skill_of = skill_lookup(RunContext(), rmap, PathAnchors(tmp_path, (_HOME,)))
        assert file_type_summary(_tables(), set(skill_of), skill_of, {}) == "1 skill"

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


class TestSkillRecordConsumers:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_local_type_resolver_keeps_mapped_types_and_gates_unmapped_skills(self, tmp_path: Path) -> None:
        from reporails_cli.core.mapper.inspect import load_registry
        from reporails_cli.core.pipeline.assemble import _local_finding_type_resolver
        from reporails_cli.core.platform.dto.pipeline import AssembleInputs

        rmap = _map(tmp_path, *_skill(tmp_path, ".claude/skills/foo"), _rec(tmp_path, ".claude/skills/bar/SKILL.md"))
        inp = AssembleInputs(
            m_findings=[], content_findings=[], client_findings=[], ruleset_map=rmap, scan_root=tmp_path,
            filter_agents=None, effective_agent="claude", lint_result=None,
        project_config=RunContext().project_config(tmp_path),
        )  # fmt: skip
        typed = _local_finding_type_resolver(RunContext(), inp, load_registry(RunContext()))
        root = tmp_path.as_posix()
        assert typed(f"{root}/.claude/skills/foo/SKILL.md") == "skills"  # mapped: the record's type
        assert typed(f"{root}/.claude/skills/foo/new.md") == "skills"  # unmapped, in a recorded skill folder
        assert typed(f"{root}/.claude/skills/other/SKILL.md") == "generic"  # unmapped, in no recorded skill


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

    @pytest.mark.unit
    @pytest.mark.subsys_map
    def test_slot_folder_reaches_the_skills_surface(self, tmp_path: Path) -> None:
        rmap = self._tree(tmp_path)
        skill_of = skill_lookup(RunContext(), rmap, PathAnchors(tmp_path, (_HOME,)))
        assert skill_of is not None
        assert _surface_key(_tables(), ".claude/skills/broken", {}, skill_of) == "skills"
        assert _surface_key(_tables(), ".claude/skills/broken/notes.md", {}, skill_of) != "skills"
