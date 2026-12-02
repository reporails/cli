"""Unit tests for symlink + content-hash deduplication in `core/agents.py`.

Multi-agent projects often expose the same physical file via several agent
surfaces — `.claude/skills/` symlinked to `.agents/skills/`, or AGENTS.md
manually copied to CLAUDE.md so codex and Claude both load it. The dedup
pipeline collapses symlinked discoveries (correctness fix — they would
otherwise inflate the score) and reports same-directory content-hash
duplicates as display-only aliases (so AGENTS.md + CLAUDE.md still classify
under their respective agents but render as one row).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from reporails_cli.core.discovery.agents import get_all_instruction_files, get_all_scannable_files
from reporails_cli.core.discovery.file_aliases import (
    get_file_aliases,
)
from reporails_cli.core.platform.config.run_context import RunContext


class TestGetAllInstructionFilesIntegration:
    """End-to-end: discovery + dedup + alias cache for `get_all_instruction_files`."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks require admin on Windows")
    def test_symlinked_skill_discovered_once_aliases_populated(self, tmp_path: Path) -> None:
        """A skill symlinked across two agent surfaces collapses, alias cache populated."""
        (tmp_path / "AGENTS.md").write_text("# Main\n")
        (tmp_path / ".agents" / "skills" / "demo").mkdir(parents=True)
        (tmp_path / ".agents" / "skills" / "demo" / "SKILL.md").write_text("# demo\n")
        (tmp_path / ".claude").mkdir()
        os.symlink(str(tmp_path / ".agents" / "skills"), str(tmp_path / ".claude" / "skills"))
        (tmp_path / "CLAUDE.md").write_text("# Claude\n")

        run = RunContext()
        files = get_all_instruction_files(run, tmp_path)
        aliases = get_file_aliases(run.aliases, tmp_path)

        skill_paths = [f for f in files if f.name == "SKILL.md"]
        assert len(skill_paths) == 1, f"Expected 1 SKILL.md after dedup, got {skill_paths}"

        canonical = skill_paths[0]
        assert canonical in aliases
        assert any("claude" in str(a) for a in aliases[canonical])

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks require admin on Windows")
    def test_discovery_keeps_the_root_link_not_the_deeper_real_file(self, tmp_path: Path) -> None:
        """A root `CLAUDE.md` link to `docs/CLAUDE.md` is the discovered file, not the deeper real file."""
        (tmp_path / "docs").mkdir()
        (tmp_path / "docs" / "CLAUDE.md").write_text("# Project\n\nRun `uv run pytest` before every commit.\n")
        (tmp_path / "CLAUDE.md").symlink_to("docs/CLAUDE.md")

        run = RunContext()
        files = get_all_scannable_files(run, tmp_path)

        assert tmp_path / "CLAUDE.md" in files
        assert tmp_path / "docs" / "CLAUDE.md" not in files
