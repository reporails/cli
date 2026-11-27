"""Find a session's transcript file: by id in a project or in any project, and a project's most recent ones."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from reporails_cli.core.discovery.agent_discovery import claude_project_dir, claude_projects_dir
from reporails_cli.core.eventbus.store import UNSAFE_ID_CHARS
from reporails_cli.core.eventbus.transcript import last_write

if TYPE_CHECKING:
    from reporails_cli.core.platform.config.run_context import RunContext

# How many of a project's transcripts the session listing keeps.
RECENT_SESSIONS = 20


def session_transcript(run: RunContext, project_root: Path, session_id: str) -> Path:
    """The transcript file of one session of the project."""
    return claude_project_dir(run, project_root) / f"{session_id}.jsonl"


def known_session(run: RunContext, project_root: Path, session_id: str) -> Path | None:
    """The transcript of session `session_id` of the project; None unless the id holds only letters, digits,
    `_` and `-` and its transcript is a file."""
    if not session_id or UNSAFE_ID_CHARS.search(session_id):
        return None
    path = session_transcript(run, project_root, session_id)
    return path if path.is_file() else None


def session_anywhere(run: RunContext, session_id: str) -> Path | None:
    """The transcript of session `session_id` in any project folder of the agent; None unless the id holds only
    letters, digits, `_` and `-` and a folder holds its transcript."""
    if not session_id or UNSAFE_ID_CHARS.search(session_id):
        return None
    try:
        return next((path for path in claude_projects_dir(run).glob(f"*/{session_id}.jsonl") if path.is_file()), None)
    except OSError:
        # Best-effort lookup: an unreadable session folder means no session.
        return None


def recent_sessions(run: RunContext, project_root: Path) -> list[Path]:
    """The project's transcripts, the most recently written first, at most `RECENT_SESSIONS`."""
    try:
        files = [path for path in claude_project_dir(run, project_root).glob("*.jsonl") if path.is_file()]
    except OSError:
        return []
    written = {path: last_write(path) or 0.0 for path in files}
    return sorted(files, key=lambda path: written[path], reverse=True)[:RECENT_SESSIONS]


def newest_session(run: RunContext, project_root: Path) -> Path | None:
    """The most recently written transcript of the project, or None when it has none."""
    return next(iter(recent_sessions(run, project_root)), None)
