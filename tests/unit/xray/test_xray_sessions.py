"""Which session the x-ray opens, the switcher's facts per session, and the page a project has running."""

from __future__ import annotations

import json
import os
import shutil
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import NoReturn

import pytest

from reporails_cli.core.eventbus.session_lookup import session_transcript
from reporails_cli.core.platform.config import bootstrap, run_context
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.errors import PlatformUnavailableError
from reporails_cli.core.platform.contract.http_get import HttpGet, HttpReply

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]


def _silent_probe(url: str, *, headers: Mapping[str, str], timeout: float, follow_redirects: bool) -> NoReturn:
    """An `HttpGet` for a port nothing listens on."""
    raise PlatformUnavailableError(f"nothing answers at {url}")


class _Reply:
    status = 200

    def __init__(self, body: dict[str, object]) -> None:
        self._body = json.dumps(body).encode()

    def header(self, name: str) -> str:
        return ""

    def chunks(self) -> Iterator[bytes]:
        yield self._body


def _answering_probe(body: dict[str, object]) -> HttpGet:
    """An `HttpGet` whose port answers `/launch` with `body`."""

    @contextmanager
    def probe(url: str, *, headers: Mapping[str, str], timeout: float, follow_redirects: bool) -> Iterator[HttpReply]:
        yield _Reply(body)

    return probe


def _pages_dir() -> Path:
    """The folder the project's page record lives in."""
    return RunContext().home().xray_pages_dir


FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "eventbus" / "transcript" / "2.1.308" / "session.jsonl"
SESSION_ENV = "CLAUDE_CODE_SESSION_ID"
PROMPT_ROW = {
    "type": "user",
    "uuid": "u-1",
    "timestamp": "2026-10-30T20:10:30.000Z",
    "sessionId": "x",
    "promptSource": "typed",
    "origin": {"kind": "human"},
    "message": {"role": "user", "content": "open the settings page"},
}


@pytest.fixture(name="project")
def _project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A project folder whose Claude transcripts live under a temporary HOME."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setattr(bootstrap, "REPORAILS_HOME", tmp_path / "home" / ".reporails")
    monkeypatch.delenv(SESSION_ENV, raising=False)
    root = tmp_path / "proj"
    (root / ".git").mkdir(parents=True)
    return root


def _session(root: Path, name: str, age_s: int, *, rows: list[dict[str, object]] | None = None) -> Path:
    """A transcript `name` of the project last written `age_s` seconds ago."""
    path = session_transcript(RunContext().home().user_home, root, name)
    path.parent.mkdir(parents=True, exist_ok=True)
    if rows is None:
        shutil.copy(FIXTURE, path)
    else:
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    stamp = path.stat().st_mtime - age_s
    os.utime(path, (stamp, stamp))
    return path


def _stamp(epoch_s: float) -> str:
    return datetime.fromtimestamp(epoch_s, tz=UTC).isoformat().replace("+00:00", "Z")


def _timed_session(root: Path, name: str, began: float, ended: float, *, cleared: bool = False) -> Path:
    """A transcript `name` of the project whose first timed row is at epoch `began` and which was last written at
    `ended`. With `cleared` it opens as a `/clear` does: a harness note, then the command row, then the first
    prompt."""
    row = {"sessionId": name, "cwd": str(root)}
    opening = [
        {
            **row,
            "type": "user",
            "isMeta": True,
            "timestamp": _stamp(began),
            "uuid": f"{name}-caveat",
            "message": {
                "role": "user",
                "content": "<local-command-caveat>The command below was run directly</local-command-caveat>",
            },
        },
        {
            **row,
            "type": "user",
            "timestamp": _stamp(began - 0.03),
            "uuid": f"{name}-command",
            "message": {
                "role": "user",
                "content": "<command-name>/clear</command-name>\n<command-message>clear</command-message>",
            },
        },
    ]
    rows = (
        [*opening, {**PROMPT_ROW, **row, "timestamp": _stamp(began + 1)}]
        if cleared
        else [{**PROMPT_ROW, **row, "timestamp": _stamp(began)}]
    )
    path = _session(root, name, 0, rows=rows)
    os.utime(path, (ended, ended))
    return path


@pytest.fixture(name="read_only_pages")
def _read_only_pages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A pages folder whose parent cannot be written."""
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o500)
    monkeypatch.setattr(run_context, "get_xray_pages_dir", lambda: locked / "xray-pages")
    yield locked
    locked.chmod(0o700)
