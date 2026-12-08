"""Unit tests for formatters/text/scorecard.py — surface health computation."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pytest
from rich.text import Text

from reporails_cli.core.discovery.file_tags import agent_surface_tables
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.platform import Omissions
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.formatters.text import item_scorecard
from reporails_cli.formatters.text.file_groups import file_type_summary
from reporails_cli.formatters.text.health import SurfaceHealth, score_column_width
from reporails_cli.formatters.text.item_scorecard import render_item_health
from reporails_cli.formatters.text.scorecard import _surface_cell
from tests.fake_surfaces import surface_scores


@dataclass
class _FileRecord:
    path: str
    skill: str = ""


@dataclass
class _RulesetMap:
    files: tuple[_FileRecord, ...]


@dataclass
class _Result:
    findings: tuple = ()
    per_file_analysis: tuple = ()


class TestComputeSurfaceScores:
    """Surface classification under absolute vs relative paths."""

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.module("src/reporails_cli/formatters/text/scorecard.py")
    def test_root_main_file_with_absolute_path_classifies_as_main(self, tmp_path: Path) -> None:
        """A single root-level CLAUDE.md with an absolute mapper path tags `main`, not `nested`.

        `ruleset_map.files[*].path` carries an absolute path. Classifying it
        directly via `classify_file` would count its leading filesystem
        components and tag the file `nested`. The fix relativizes against
        `project_root` first, mirroring how findings are already keyed.
        """
        absolute_main = (tmp_path / "CLAUDE.md").as_posix()
        ruleset = _RulesetMap(files=(_FileRecord(path=absolute_main),))

        surfaces = surface_scores(_Result(), tmp_path, tmp_path / "home", ruleset_map=ruleset)

        names = {s.name: s.file_count for s in surfaces}
        assert names.get("Main") == 1
        assert "Nested" not in names, "root CLAUDE.md must not appear as a Nested surface"

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.module("src/reporails_cli/formatters/text/scorecard.py")
    def test_copilot_main_file_classifies_as_main_not_nested(self, tmp_path: Path) -> None:
        """Copilot's main file always lives one directory deep
        (`.github/copilot-instructions.md`) — a path-depth heuristic tuned for
        Claude's bare-root `CLAUDE.md` mis-reads that fixed location as `Nested`."""
        (tmp_path / ".github").mkdir()
        main_path = (tmp_path / ".github" / "copilot-instructions.md").as_posix()
        ruleset = _RulesetMap(files=(_FileRecord(path=main_path),))

        surfaces = surface_scores(_Result(), tmp_path, tmp_path / "home", ruleset_map=ruleset)

        names = {s.name: s.file_count for s in surfaces}
        assert names.get("Main") == 1
        assert "Nested" not in names

    @pytest.mark.unit
    @pytest.mark.subsys_diagnostic
    @pytest.mark.module("src/reporails_cli/formatters/text/scorecard.py")
    def test_referenced_group_carries_no_score_even_when_its_files_are_scored(self, tmp_path: Path) -> None:
        """A referenced file is never loaded, so its group has no score in any view, whatever the server scored."""
        (tmp_path / "docs").mkdir()
        analysis = _Analysis(file="docs/guide.md", display_score=4.7)
        ruleset = _RulesetMap(files=(_FileRecord(path=(tmp_path / "docs" / "guide.md").as_posix()),))

        surfaces = surface_scores(
            _Result(per_file_analysis=(analysis,)),
            tmp_path,
            tmp_path / "home",
            ruleset_map=ruleset,
            file_type_by_path={"docs/guide.md": "referenced"},
        )

        assert {s.name: s.score for s in surfaces} == {"Referenced": None}


@dataclass
class _Analysis:
    file: str
    display_score: float
    stats: dict = field(default_factory=lambda: {"atoms": 3})


class TestScopeCountsNameFilesLikeTheSections:
    """The Scope `capabilities:` counts key each file through the group key the sections use."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    @pytest.mark.module("src/reporails_cli/formatters/text/file_groups.py")
    @pytest.mark.parametrize(
        ("path", "expected"),
        [
            (".github/copilot-instructions.md", "1 main"),
            (".cursor/rules/x.mdc", "1 rule"),
            (".github/instructions/py.instructions.md", "1 rule"),
            ("CLAUDE.md", "1 main"),
        ],
    )
    def test_one_file_counts_under_its_section_group(self, tmp_path: Path, path: str, expected: str) -> None:
        """The Scope names a Copilot main file `main` and a Cursor or Copilot path-scoped rule `rule`, as the
        sections group them; the raw path tag read `nested` and `file`."""
        run = RunContext()
        anchors = PathAnchors(tmp_path, (tmp_path / "home",))

        line = file_type_summary(agent_surface_tables(run), {path}, None, {}, anchors)

        assert line == expected

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    @pytest.mark.module("src/reporails_cli/formatters/text/file_groups.py")
    def test_groups_print_in_the_one_group_order(self, tmp_path: Path) -> None:
        """Counts follow `FILE_PANEL_ORDER`, the order the sections and the Summary rows print in."""
        run = RunContext()
        anchors = PathAnchors(tmp_path, (tmp_path / "home",))
        paths = {".claude/rules/a.md", "CLAUDE.md", ".github/copilot-instructions.md"}

        line = file_type_summary(agent_surface_tables(run), paths, None, {}, anchors)

        assert line == "2 main, 1 rule"


class TestNotScoredCell:
    """The surface and item rows share one `not scored` text and one score column."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    @pytest.mark.module("src/reporails_cli/formatters/text/item_scorecard.py")
    def test_item_and_surface_rows_put_the_finding_count_in_one_column(self) -> None:
        """An unscored item row and a scored one start their finding counts in the same column, as the surface
        rows do; the item row used to pad `not scored` to a different width than the score."""
        unscored = SurfaceHealth(name="a", score=None, file_count=1, finding_count=3, item_count=1)
        scored = SurfaceHealth(name="b", score=7.2, file_count=1, finding_count=3, item_count=1)

        with item_scorecard.console.capture() as captured:
            render_item_health([unscored, scored])
        item_rows = [line for line in captured.get().splitlines() if "findings" in line]
        surface_rows = [
            Text.from_markup(_surface_cell(s, 4, 1, score_width=score_column_width([unscored, scored]))).plain
            for s in (unscored, scored)
        ]

        for rows in (item_rows, surface_rows):
            assert len(rows) == 2, rows
            assert rows[0].index("3 findings") == rows[1].index("3 findings"), rows


@dataclass
class _Quality:
    display_score: float


@dataclass
class _Stats:
    errors: int = 0
    warnings: int = 0
    infos: int = 0


@dataclass
class _Finding:
    severity: str
    rule: str = "CORE:R:0001"
    message: str = "example finding"
    convention: bool = False


@dataclass
class _VerdictResult:
    quality: _Quality | None
    stats: _Stats
    findings: tuple = ()
    per_file_analysis: tuple = ()
    omissions: Omissions = field(default_factory=Omissions)
