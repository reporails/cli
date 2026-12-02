"""Memory + subagent_memory directory entries classify to their capability type (not `generic`)."""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from reporails_cli.core.classify import _parse_file_types, classify_files
from reporails_cli.core.discovery.agent_config import categorize_file_type, load_config_file_types
from reporails_cli.core.discovery.agent_discovery import claude_project_folder_name, discover_from_config
from reporails_cli.core.discovery.exclusions import load_run_exclusions, no_exclusions
from reporails_cli.core.platform.config.run_context import RunContext


@pytest.fixture
def memory_fixture(tmp_path: Path) -> Path:
    """Project with .claude/agent-memory/<agent>/MEMORY.md + local variant + CLAUDE.md."""
    (tmp_path / ".claude" / "agent-memory" / "foo").mkdir(parents=True)
    (tmp_path / ".claude" / "agent-memory" / "foo" / "MEMORY.md").write_text("# foo memory\n")
    (tmp_path / ".claude" / "agent-memory-local" / "bar").mkdir(parents=True)
    (tmp_path / ".claude" / "agent-memory-local" / "bar" / "MEMORY.md").write_text("# bar local memory\n")
    (tmp_path / "CLAUDE.md").write_text(
        "# Project\n\nSee [foo](.claude/agent-memory/foo/MEMORY.md) and "
        "[bar](.claude/agent-memory-local/bar/MEMORY.md).\n"
    )
    return tmp_path


class TestCategorizeFileType:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_trailing_slash_pattern_is_instruction_not_skip(self) -> None:
        """memory + subagent_memory directory-glob patterns must enumerate, not skip."""
        assert (
            categorize_file_type(
                [".claude/agent-memory/*/", "~/.claude/agent-memory/*/"],
                {"scope": "task_scoped"},
            )
            == "instruction"
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_absolute_system_paths_still_skip(self) -> None:
        """Managed-config absolute paths remain skipped — unchanged behavior."""
        assert categorize_file_type(["/etc/claude-code/CLAUDE.md"], {"format": "freeform"}) == "skip"


class TestMemoryClassification:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_subagent_memory_files_classify_as_subagent_memory(self, memory_fixture: Path) -> None:
        """.claude/agent-memory/<agent>/*.md + .claude/agent-memory-local/<agent>/*.md
        receive file_type=subagent_memory, NOT generic.
        """
        result = discover_from_config(
            RunContext(),
            memory_fixture,
            "claude",
            load_run_exclusions(RunContext().project_config(memory_fixture), memory_fixture),
        )
        assert result is not None
        instruction, _rule, _config = result

        fts = load_config_file_types(RunContext().rules().file_type_documents("claude"))
        assert fts is not None
        file_types = _parse_file_types(fts)
        classified = classify_files(memory_fixture, instruction, file_types, RunContext(), generic_scanning=True)

        memory_files = {
            cf.path.relative_to(memory_fixture).as_posix(): cf.file_type
            for cf in classified
            if cf.path.is_relative_to(memory_fixture)
        }

        assert memory_files.get(".claude/agent-memory/foo/MEMORY.md") == "subagent_memory"
        assert memory_files.get(".claude/agent-memory-local/bar/MEMORY.md") == "subagent_memory"
        # Sanity: no memory file should land in the generic bucket
        assert "generic" not in (
            memory_files.get(".claude/agent-memory/foo/MEMORY.md"),
            memory_files.get(".claude/agent-memory-local/bar/MEMORY.md"),
        )

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_main_still_classifies_to_main(self, memory_fixture: Path) -> None:
        """CLAUDE.md at project root still gets file_type=main — fix did not regress main routing."""
        result = discover_from_config(
            RunContext(),
            memory_fixture,
            "claude",
            load_run_exclusions(RunContext().project_config(memory_fixture), memory_fixture),
        )
        assert result is not None
        instruction, _rule, _config = result

        fts = load_config_file_types(RunContext().rules().file_type_documents("claude"))
        assert fts is not None
        file_types = _parse_file_types(fts)
        classified = classify_files(memory_fixture, instruction, file_types, RunContext(), generic_scanning=False)

        root_claude = next(
            (
                cf
                for cf in classified
                if cf.path.is_relative_to(memory_fixture)
                and cf.path.relative_to(memory_fixture).as_posix() == "CLAUDE.md"
            ),
            None,
        )
        assert root_claude is not None
        assert root_claude.file_type == "main"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_memory_index_eager_siblings_on_demand(self, tmp_path: Path) -> None:
        """MEMORY.md keeps session_start (eager index); sibling entries flip to on_demand (recalled)."""
        mem = tmp_path / ".claude" / "agent-memory" / "foo"
        mem.mkdir(parents=True)
        (mem / "MEMORY.md").write_text("# index\n")
        (mem / "topic.md").write_text("# a recalled topic\n")
        (tmp_path / "CLAUDE.md").write_text("# Project\n")

        result = discover_from_config(
            RunContext(), tmp_path, "claude", load_run_exclusions(RunContext().project_config(tmp_path), tmp_path)
        )
        assert result is not None
        instruction, _rule, _config = result
        fts = load_config_file_types(RunContext().rules().file_type_documents("claude"))
        assert fts is not None
        classified = classify_files(tmp_path, instruction, _parse_file_types(fts), RunContext(), generic_scanning=False)

        by_name = {cf.path.name: cf for cf in classified if cf.file_type == "subagent_memory"}
        assert by_name["MEMORY.md"].properties.get("loading") == "session_start"
        assert by_name["topic.md"].properties.get("loading") == "on_demand"


@pytest.fixture
def short_root() -> Iterator[Path]:
    """A scratch folder near the temp root: the memory folder's name spells the whole project path, so a project
    under pytest's deep temp path passes Windows' 260-character path limit."""
    root = Path(tempfile.mkdtemp(prefix="rv"))
    yield root
    shutil.rmtree(root, ignore_errors=True)


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_memory_folder_is_found_for_a_project_path_with_underscore_and_dot(short_root: Path, monkeypatch) -> None:
    from reporails_cli.core.discovery.memory_locator import memory_entries_for_agent

    project = short_root / "rv_mem.proj"
    project.mkdir()
    home = short_root / "home"
    folder = home / ".claude" / "projects" / claude_project_folder_name(project) / "memory"
    folder.mkdir(parents=True)
    (folder / "MEMORY.md").write_text("# Memory\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Path.home() reads USERPROFILE on Windows

    entries = memory_entries_for_agent(RunContext(), "claude", project, no_exclusions(project))

    assert [e.path.name for e in entries] == ["MEMORY.md"]
