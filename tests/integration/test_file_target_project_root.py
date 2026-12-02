"""A file target roots on the folder the command runs in, never on the home directory or an unrelated folder.

A user-level agent folder (`~/.claude`) is checked on its own: nothing outside it is read.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.cli.main import app
from reporails_cli.interfaces.mcp import tools
from tests.fake_models import no_models

runner = CliRunner()

_MAIN_TEXT = "# Notes\n\nAlways run the tests before committing.\n"
_BAD_HOOK_SETTINGS = '{"hooks": {"PreToolUse2": [{"hooks": [{"type": "command", "command": "echo hi"}]}]}}\n'


@pytest.fixture
def scratch_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A home with two unrelated project folders; one holds a directory that raises on read."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    (home / "other-a" / "src").mkdir(parents=True)
    (home / "other-a" / "CLAUDE.md").write_text(_MAIN_TEXT, encoding="utf-8")
    locked = home / "other-b" / "locked"
    locked.mkdir(parents=True)
    (locked / "CLAUDE.md").write_text(_MAIN_TEXT, encoding="utf-8")
    locked.chmod(0)
    yield home
    locked.chmod(0o755)


@pytest.fixture
def reads_outside(scratch_home: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record every directory listing under the scratch home that lies outside `~/.claude`."""
    seen: list[str] = []
    allowed = scratch_home / ".claude"

    def note(path: object) -> None:
        try:
            p = Path(os.fspath(path)).absolute()  # type: ignore[arg-type]
        except TypeError:
            return
        if p.is_relative_to(scratch_home) and not (p == allowed or p.is_relative_to(allowed)):
            seen.append(str(p))

    real_scandir, real_listdir, real_walk = os.scandir, os.listdir, os.walk

    def scandir(path: object = ".") -> object:
        note(path)
        return real_scandir(path)  # type: ignore[arg-type]

    def listdir(path: object = ".") -> list[str]:
        note(path)
        return real_listdir(path)  # type: ignore[arg-type]

    def walk(top: object, *args: object, **kwargs: object) -> Iterator[object]:
        note(top)
        return real_walk(top, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "scandir", scandir)
    monkeypatch.setattr(os, "listdir", listdir)
    monkeypatch.setattr(os, "walk", walk)
    return seen


def _write_user_level(home: Path) -> tuple[Path, Path]:
    user_dir = home / ".claude"
    user_dir.mkdir()
    main = user_dir / "CLAUDE.md"
    main.write_text(_MAIN_TEXT, encoding="utf-8")
    config = user_dir / "settings.json"
    config.write_text(_BAD_HOOK_SETTINGS, encoding="utf-8")
    return main, config


def _check(cwd: Path, target: Path) -> dict:
    previous = os.getcwd()
    os.chdir(cwd)
    try:
        result = runner.invoke(app, ["check", str(target), "--agent", "claude", "-f", "json"])
    finally:
        os.chdir(previous)
    assert result.exit_code in (0, 1), result.output
    return json.loads(result.output)


def _findings(payload: dict) -> set[tuple[str, int]]:
    return {(f["rule"], f["line"]) for entry in payload["files"].values() for f in entry.get("findings", [])}


@pytest.mark.integration
@pytest.mark.subsys_cli_ux
def test_validating_a_user_level_file_reads_nothing_outside_its_folder(
    scratch_home: Path, reads_outside: list[str]
) -> None:
    main, config = _write_user_level(scratch_home)
    for target in (main, config):
        payload = tools.run_pipeline_for_path(
            str(target), full=True, project_root=target.parent, run=RunContext(), models=no_models()
        )[0]
        assert reads_outside == []
        assert list(payload["files"]) == [target.name]
