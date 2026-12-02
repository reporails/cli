"""Memory + subagent_memory directory entries classify to their capability type (not `generic`)."""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from reporails_cli.core.discovery.agent_config import categorize_file_type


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
