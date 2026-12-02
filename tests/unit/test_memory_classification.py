"""Memory + subagent_memory directory entries classify to their capability type (not `generic`)."""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest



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


@pytest.fixture
def short_root() -> Iterator[Path]:
    """A scratch folder near the temp root: the memory folder's name spells the whole project path, so a project
    under pytest's deep temp path passes Windows' 260-character path limit."""
    root = Path(tempfile.mkdtemp(prefix="rv"))
    yield root
    shutil.rmtree(root, ignore_errors=True)
