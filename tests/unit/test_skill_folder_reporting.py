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
from reporails_cli.formatters.text import display, item_scorecard, scorecard
from reporails_cli.formatters.text.display_constants import skill_lookup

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


class TestSkillFolderCounting:
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_a_path_equal_to_its_skill_folder_is_named_like_the_skill(self) -> None:
        from reporails_cli.formatters.text.display_constants import friendly_name

        assert friendly_name(".claude/skills/broken", "skills:broken", ".claude/skills/broken") == "broken"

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
