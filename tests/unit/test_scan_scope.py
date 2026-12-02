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
    filter_agents_by_exclusions,
    get_all_instruction_files,
    get_all_scannable_files,
    get_known_agents,
)
from reporails_cli.core.discovery.exclusions import parse_run_exclusions
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.discovery import DetectedAgent, OwnAccountOnly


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
    def test_target_files_only_no_ancestor_walk(self, tmp_path: Path) -> None:
        """Cwd is project root: parent CLAUDE.md files are NOT surfaced."""
        (tmp_path / ".git").mkdir()
        (tmp_path / "CLAUDE.md").write_text("# root")
        a = tmp_path / "a"
        a.mkdir()
        (a / "CLAUDE.md").write_text("# a")
        b = a / "b"
        b.mkdir()

        # Running from `b` — both ancestors are out of scope
        files = get_all_instruction_files(RunContext(), b)
        names = {f.as_posix() for f in files}
        assert (tmp_path / "CLAUDE.md").as_posix() not in names
        assert (a / "CLAUDE.md").as_posix() not in names

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_sibling_tree_excluded_from_subdir_run(self, tmp_path: Path) -> None:
        """Running from a subdirectory: parent + sibling files are all out of scope."""
        (tmp_path / ".git").mkdir()
        (tmp_path / "CLAUDE.md").write_text("# root")
        a = tmp_path / "a"
        a.mkdir()
        (a / "CLAUDE.md").write_text("# a")
        sibling = tmp_path / "sibling"
        sibling.mkdir()
        (sibling / "CLAUDE.md").write_text("# sibling")
        b = a / "b"
        b.mkdir()

        # Running from `b` — only `b` and below are in scope
        files = get_all_instruction_files(RunContext(), b)
        names = {f.as_posix() for f in files}
        assert (tmp_path / "CLAUDE.md").as_posix() not in names
        assert (a / "CLAUDE.md").as_posix() not in names, "Parent CLAUDE.md must NOT surface — cwd is project root"
        assert (sibling / "CLAUDE.md").as_posix() not in names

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


class TestUserScopeSubagentMemoryExclusion:
    """Default repo discovery drops cross-project user-scope subagent_memory.

    The global `~/.claude/agent-memory/*/` surface enumerates every subagent
    role's memory regardless of project; a repo-scoped `ails check` must not
    auto-pull it. Repo-local `.claude/agent-memory/*/` stays in scope.
    """

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.parametrize(
        "pattern, external",
        [
            ("~/.claude/agent-memory/*/", True),
            ("/etc/agents/x.md", True),
            ("C:\\Users\\x\\note.md", True),
            (".claude/agent-memory/*/", False),
            (".claude/agent-memory-local/*/", False),
            ("**/CLAUDE.md", False),
        ],
        ids=["home", "absolute", "drive", "repo-local", "repo-local-2", "glob"],
    )
    def test_external_pattern_classifier(self, pattern: str, external: bool) -> None:
        from reporails_cli.core.platform.utils.utils import is_rooted_pattern

        assert is_rooted_pattern(pattern) is external

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_subagent_memory_is_opt_in(self) -> None:
        from reporails_cli.core.discovery.agent_discovery import _USER_SCOPE_OPT_IN_CAPABILITIES

        assert "subagent_memory" in _USER_SCOPE_OPT_IN_CAPABILITIES


class TestProjectConfigSurfaceAdjustments:
    """`.ails/config.yml` surface include/exclude + Codex fallback filenames."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_exclude_files_drops_matching_instruction_and_rule_files(self, tmp_path: Path) -> None:
        """`exclude_files` globs drop matching instruction + rule files, keeping the rest."""
        agent = DetectedAgent(
            agent_type=get_known_agents(RunContext())["claude"],
            instruction_files=[tmp_path / "CLAUDE.md", tmp_path / ".claude" / "agents" / "lead.md"],
            rule_files=[tmp_path / ".claude" / "rules" / "keep.md", tmp_path / ".claude" / "skills" / "drop.md"],
        )

        filtered = filter_agents_by_exclusions(
            [agent], parse_run_exclusions(tmp_path, (), (".claude/agents/lead.md", ".claude/skills/**"))
        )

        assert len(filtered) == 1
        inst = {f.as_posix() for f in filtered[0].instruction_files}
        rules = {f.as_posix() for f in filtered[0].rule_files}
        assert (tmp_path / "CLAUDE.md").as_posix() in inst
        assert (tmp_path / ".claude" / "agents" / "lead.md").as_posix() not in inst
        assert (tmp_path / ".claude" / "rules" / "keep.md").as_posix() in rules
        assert (tmp_path / ".claude" / "skills" / "drop.md").as_posix() not in rules

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_exclude_files_drops_agent_with_no_remaining_instructions(self, tmp_path: Path) -> None:
        """An agent whose only instruction file is excluded is dropped entirely."""
        agent = DetectedAgent(
            agent_type=get_known_agents(RunContext())["claude"],
            instruction_files=[tmp_path / ".claude" / "agents" / "lead.md"],
        )

        filtered = filter_agents_by_exclusions([agent], parse_run_exclusions(tmp_path, (), ("**/lead.md",)))

        assert filtered == []


# ── Copilot/Cursor's `.vscode/` config surfaces ────


# ── the synced-skills prune ────


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_synced_skills_prune_skips_every_account_folder_but_the_signed_in_one(tmp_path: Path) -> None:
    """`OwnAccountOnly.prunes` answers for the folder it is asked about: an account folder under
    `skills/synced/` is pruned unless it is the signed-in account's, and `skills/synced/` itself is entered."""
    synced = tmp_path / "skills" / "synced"
    own, other = synced / "own-account", synced / "other-account"
    for folder in (own, other):
        folder.mkdir(parents=True)
    pruner = OwnAccountOnly(parse_run_exclusions(tmp_path, [], []), "own-account")

    assert pruner.prunes(str(other), other.name, str(other)) is True
    assert pruner.prunes(str(own), own.name, str(own)) is False
    assert pruner.prunes(str(synced), synced.name, str(synced)) is False
    assert OwnAccountOnly(pruner.inner, None).prunes(str(own), own.name, str(own)) is True
