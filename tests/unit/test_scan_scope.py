"""Tests for scan scope containment.

Verifies that `ails check /foo` discovers files matching the agent's actual
loading model: ancestor walk from /foo to project root for eager files
(main, override), descendant walk from /foo for nested per-subdirectory files.

External instruction surface files (~/..., absolute paths from config patterns)
are intentionally included by agent discovery — they are part of the instruction
surface even though they live outside the repo. Scope assertions filter these out.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.classify import classify_files, load_file_types
from reporails_cli.core.discovery.agents import (
    get_all_scannable_files,
)
from reporails_cli.core.platform.config.run_context import RunContext


def _is_external(f: Path, scope: Path) -> bool:
    """True if f is an external instruction surface file (outside any tmp scope)."""
    return not str(f).startswith("/tmp/")


def _make_nested_project(tmp_path: Path) -> Path:
    """Create a parent project with a child subdirectory, each with instruction files.

    Structure:
        tmp/
        ├── .git/
        ├── CLAUDE.md              (parent)
        ├── .claude/rules/parent.md
        └── child/
            ├── CLAUDE.md          (child)
            └── .claude/rules/child.md

    Returns the child directory path.
    """
    # Parent project markers
    (tmp_path / ".git").mkdir()
    (tmp_path / "CLAUDE.md").write_text("# Parent instructions")
    (tmp_path / ".claude" / "rules").mkdir(parents=True)
    (tmp_path / ".claude" / "rules" / "parent.md").write_text("# Parent rule")

    # Child directory with its own instruction files
    child = tmp_path / "child"
    child.mkdir()
    (child / "CLAUDE.md").write_text("# Child instructions")
    (child / ".claude" / "rules").mkdir(parents=True)
    (child / ".claude" / "rules" / "child.md").write_text("# Child rule")

    return child


def _make_backbone_project(tmp_path: Path) -> Path:
    """Create a parent project with backbone.yml and a child subdirectory.

    Structure:
        tmp/
        ├── .git/
        ├── .ails/backbone.yml
        ├── CLAUDE.md
        └── child/
            └── CLAUDE.md

    Returns the child directory path.
    """
    (tmp_path / ".git").mkdir()
    (tmp_path / ".ails").mkdir()
    (tmp_path / ".ails" / "backbone.yml").write_text("version: 3\n")
    (tmp_path / "CLAUDE.md").write_text("# Parent instructions")

    child = tmp_path / "child"
    child.mkdir()
    (child / "CLAUDE.md").write_text("# Child instructions")

    return child


def _classify_for_agent(scan_root: Path, files: list[Path], agent: str) -> dict[str, str]:
    """Classify files via the agent's config and return {filename → file_type} for inspection."""
    file_types = load_file_types(RunContext().rules().file_type_documents(agent), agent)
    classified = classify_files(scan_root, files, file_types, RunContext())
    out: dict[str, str] = {}
    for cf in classified:
        out[cf.path.as_posix()] = cf.file_type
    return out


class TestAncestorWalkAndClassification:
    """Discovery and classification mirror agent loading model."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_copilot_root_only_pattern(self, tmp_path: Path) -> None:
        """`.github/copilot-instructions.md` is project-root-only — resolved from cwd."""
        (tmp_path / ".git").mkdir()
        gh = tmp_path / ".github"
        gh.mkdir()
        (gh / "copilot-instructions.md").write_text("# repo")
        # Stray copilot-instructions.md in a subdirectory of cwd
        sub_gh = tmp_path / "sub" / ".github"
        sub_gh.mkdir(parents=True)
        (sub_gh / "copilot-instructions.md").write_text("# stray")

        # Running from tmp_path (the project root) — only tmp_path/.github/ surfaces
        files = get_all_scannable_files(RunContext(), tmp_path)
        names = {f.as_posix() for f in files}
        assert (gh / "copilot-instructions.md").as_posix() in names
        assert (sub_gh / "copilot-instructions.md").as_posix() not in names


# ── Copilot/Cursor's `.vscode/` config surfaces ────


# ── the synced-skills prune ────
