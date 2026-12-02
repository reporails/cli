"""A Claude Code plugin's own skills, agents and commands are Claude files.

A plugin is a directory holding `.claude-plugin/plugin.json`; its components sit at the
plugin root (`skills/<name>/SKILL.md`, `agents/*.md`, `commands/*.md`), not under
`.claude/`. Discovery, classification and the mapper resolve them from the plugin root,
at the project root or below it (a marketplace's `plugins/<name>/`). A top-level
`skills/` folder in a project with no plugin manifest is not a plugin's skills.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.classify import classify_files, load_file_types
from reporails_cli.core.discovery.agent_discovery import discover_from_config
from reporails_cli.core.discovery.agents import (
    detect_agents,
    get_all_instruction_files,
)
from reporails_cli.core.discovery.exclusions import load_run_exclusions
from reporails_cli.core.discovery.features import scan_for_target
from reporails_cli.core.platform.config.run_context import RunContext

MANIFEST = ".claude-plugin/plugin.json"
SKILL = "---\nname: fmt\ndescription: Formats Python files\n---\n\nRun `ruff format` on each changed file.\n"
AGENT = "---\nname: reviewer\ndescription: Reviews diffs\n---\n\nReview the diff for missing tests.\n"
COMMAND = "---\ndescription: Show status\n---\n\nPrint the deploy status.\n"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _plugin(root: Path) -> None:
    _write(root / MANIFEST, '{"name": "demo", "description": "Demo plugin"}\n')
    _write(root / "skills" / "fmt" / "SKILL.md", SKILL)
    _write(root / "agents" / "reviewer.md", AGENT)
    _write(root / "commands" / "status.md", COMMAND)


def _rel(project: Path, files: list[Path]) -> set[str]:
    return {f.relative_to(project).as_posix() for f in files}


def _scope(project: Path) -> set[str]:
    detected = detect_agents(RunContext(), project)
    agents = [a for a in detected if a.agent_type.id != "generic"] or detected
    return _rel(project, get_all_instruction_files(RunContext(), project, agents=agents))


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_a_plugin_at_the_project_root_is_a_claude_project(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    _plugin(project)
    assert _scope(project) == {"skills/fmt/SKILL.md", "agents/reviewer.md", "commands/status.md"}
    discovered = discover_from_config(
        RunContext(), project, "claude", load_run_exclusions(RunContext().project_config(project), project)
    )
    assert discovered is not None
    assert _rel(project, discovered[2]) == {MANIFEST}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_plugin_components_classify_as_claude_types(tmp_path: Path) -> None:
    project = tmp_path / "market"
    _plugin(project / "plugins" / "demo")
    files = [
        project / "plugins/demo/skills/fmt/SKILL.md",
        project / "plugins/demo/agents/reviewer.md",
        project / "plugins/demo/commands/status.md",
        project / "plugins/demo" / MANIFEST,
    ]
    classified = {
        c.path: c.file_type
        for c in classify_files(
            project, files, load_file_types(RunContext().rules().file_type_documents("claude"), "claude"), RunContext()
        )
    }
    assert [classified.get(f) for f in files] == ["skills", "agents", "commands", "plugins"]


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_plugin_root_skills_and_agents_count_toward_the_capability_surfaces(tmp_path: Path) -> None:
    """Skills and agents that live only under a plugin root are found by the level's
    surface detection, the same files discovery finds and checks."""
    from reporails_cli.core.discovery.features import _agent_surface_files

    _plugin(tmp_path)
    assert _rel(
        tmp_path,
        _agent_surface_files(
            RunContext(), tmp_path, "claude", "skills", scan_for_target(RunContext().project_config(tmp_path), tmp_path)
        ),
    ) == {"skills/fmt/SKILL.md"}
    assert _rel(
        tmp_path,
        _agent_surface_files(
            RunContext(), tmp_path, "claude", "agents", scan_for_target(RunContext().project_config(tmp_path), tmp_path)
        ),
    ) == {"agents/reviewer.md"}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_a_top_level_skills_folder_without_a_plugin_manifest_is_not_a_surface(tmp_path: Path) -> None:
    from reporails_cli.core.discovery.features import _agent_surface_files

    _write(tmp_path / "skills" / "fmt" / "SKILL.md", SKILL)
    assert (
        _agent_surface_files(
            RunContext(), tmp_path, "claude", "skills", scan_for_target(RunContext().project_config(tmp_path), tmp_path)
        )
        == []
    )


def _excluded_plugin_project(tmp_path: Path) -> Path:
    _write(tmp_path / "CLAUDE.md", "# Project\n\nRun `make test` before committing.\n")
    _write(tmp_path / ".ails" / "config.yml", "exclude_dirs:\n  - third_party\n")
    _plugin(tmp_path / "third_party" / "vendored-plugin")
    return tmp_path
