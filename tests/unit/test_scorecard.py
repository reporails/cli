"""Unit tests for formatters/text/scorecard.py — surface health computation."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.platform import Omissions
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
