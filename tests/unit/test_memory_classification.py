"""Memory + subagent_memory directory entries classify to their capability type (not `generic`)."""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from reporails_cli.core.discovery.agent_config import categorize_file_type
from reporails_cli.core.discovery.agent_discovery import claude_project_folder_name
from reporails_cli.core.discovery.exclusions import no_exclusions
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
