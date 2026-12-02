"""`ails expected-loads`: the files Claude Code loads for a session in a folder, and the AGENTS.md it skips."""

from __future__ import annotations

import json
import os
import stat
import sys
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.discovery.read_gates import claude_agents_md_reads
from reporails_cli.core.pipeline.expected_loads import expected_loads
from reporails_cli.core.platform.config import claude_settings
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.cli.main import app

runner = CliRunner()


def _write(path: Path, text: str | None = None) -> Path:
    if text is None:
        text = "# Agents\n\nBuild with make.\n" if path.name == "AGENTS.md" else "# Notes\n\nRun the tests.\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _mode(mode: str, plugin_id: str = "agents-md@builtin") -> None:
    settings = Path.home() / ".claude" / "settings.json"
    data = {"pluginConfigs": {plugin_id: {"options": {"instructionFiles": mode}}}}
    _write(settings, json.dumps(data))


@pytest.fixture(autouse=True)
def _no_managed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real = claude_settings._settings_patterns

    def patterns(rules_root: Path) -> dict[str, list[str]]:
        scopes = real(rules_root)
        scopes["managed"] = [str(tmp_path / "managed" / "managed-settings.json")]
        scopes["managed_dropin"] = [str(tmp_path / "managed" / "d" / "*.json")]
        return scopes

    monkeypatch.setattr(claude_settings, "_settings_patterns", patterns)


def _project(tmp_path: Path) -> Path:
    return tmp_path / "proj"


def _by_name(items: list[dict], root: Path) -> dict[str, dict]:
    return {Path(i["path"]).relative_to(root).as_posix(): i for i in items}


def _home_items(items: list[dict]) -> dict[str, dict]:
    """The entries under the user's `~/.claude/`, by path relative to it."""
    home = Path.home() / ".claude"
    return {Path(i["path"]).relative_to(home).as_posix(): i for i in items if Path(i["path"]).is_relative_to(home)}


def _link(link: Path, target: str) -> None:
    link.parent.mkdir(parents=True, exist_ok=True)
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks cannot be created here")


def _skipped_reasons(out: dict, root: Path) -> dict[str, str]:
    return {k: v["reason"] for k, v in _by_name(out["skipped"], root).items()}


def _alias_names(out: dict, root: Path) -> dict[str, str]:
    resolved = root.resolve()
    return {
        Path(a["path"]).relative_to(resolved).as_posix(): Path(a["same_as"]).relative_to(resolved).as_posix()
        for a in out["aliases"]
    }


def _managed_only_project(root: Path) -> None:
    _write(root / "CLAUDE.md")
    _write(root / "CLAUDE.local.md")
    _link(root / "AGENTS.md", "CLAUDE.md")
    _write(root / ".claude" / "rules" / "style.md")
    _write(root / ".claude" / "rules" / "scoped.md", "---\npaths:\n  - src/**\n---\n\nUse type hints.\n")
    _write(root / "sub" / "CLAUDE.md")
    _write(root / "sub" / ".claude" / "rules" / "x.md")
    _write(Path.home() / ".claude" / "CLAUDE.md")
    _write(Path.home() / ".claude" / "rules" / "pref.md")


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_command_rejects_a_path_that_is_not_a_folder(tmp_path: Path) -> None:
    _write(tmp_path / "CLAUDE.md")
    for bad in (tmp_path / "typo-dir", tmp_path / "CLAUDE.md"):
        result = runner.invoke(app, ["expected-loads", str(bad)])
        assert result.exit_code == 2
        assert "Path not found or not a folder" in result.output


def _causes(out: dict, root: Path) -> dict[str, str | None]:
    return {name: item["cause"] for name, item in _by_name(out["skipped"], root).items()}


# --- event-log folder: private and pruned ---------------------------------------------------

DAY = 86400.0


def _log(folder: Path, session: str, part: int, age_days: float, size: int = 10) -> Path:
    path = folder / f"{session}.1700000000000.{part}.jsonl"
    folder.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    stamp = time.time() - age_days * DAY
    os.utime(path, (stamp, stamp))
    return path


def _xray() -> Path:
    return Path.home() / ".reporails" / "xray"


def _answer(root: Path) -> dict:
    out = expected_loads(RunContext(), root)
    return {k: v for k, v in out.items() if k != "event_log_dir"}


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no POSIX file modes")
def test_non_log_files_are_left_alone_and_logs_become_private(tmp_path: Path) -> None:
    folder = _xray()
    other = _write(folder / "notes.txt", "mine")
    oddly = _write(folder / "plain.jsonl", "{}")  # not the log name pattern
    for p in (other, oddly):
        os.utime(p, (1, 1))
    log = _log(folder, "s", 0, 1)
    log.chmod(0o644)
    folder.chmod(0o755)
    expected_loads(RunContext(), _project(tmp_path))
    assert other.read_text() == "mine"
    assert oddly.exists()
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700


def _how_by_name(out: dict, root: Path) -> dict[str, str]:
    resolved = root.resolve()
    return {Path(a["path"]).relative_to(resolved).as_posix(): a["how"] for a in out["aliases"]}


_SHARED = "# Shared\n\n- Write tests.\n"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_agents_md_is_a_copy_of_a_managed_claude_md(tmp_path: Path) -> None:
    root = _project(tmp_path)
    managed = _write(tmp_path / "managed" / "CLAUDE.md", _SHARED)
    _write(root / "CLAUDE.md", "# Root\n\n- Use pnpm.\n")
    _write(root / "AGENTS.md", _SHARED)
    reads = claude_agents_md_reads(RunContext(), [root / "AGENTS.md"], root, {managed: "session_start"})
    assert [(a.path, a.same_as, a.how) for a in reads.aliases] == [(root / "AGENTS.md", managed, "copy")]
    assert reads.skipped == []


_ACCOUNT = "o_a"


def _posix(path: str) -> str:
    return path.replace("\\", "/")


def _synced(name: str, account: str) -> None:
    _write(
        Path.home() / ".claude" / "skills" / "synced" / account / name / "SKILL.md",
        f"---\nname: {name}\ndescription: Synced.\n---\n\n# {name}\n",
    )


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_the_signed_in_account_is_read_again_only_when_the_file_changes(monkeypatch: pytest.MonkeyPatch) -> None:
    path = Path.home() / ".claude.json"
    _write(path, json.dumps({"oauthAccount": {"organizationUuid": "o", "accountUuid": "a"}}))
    reads: list[Path] = []
    real = claude_settings._read_json

    def counting(target: Path) -> dict:
        reads.append(target)
        return real(target)

    monkeypatch.setattr(claude_settings, "_read_json", counting)
    run = RunContext()
    assert [claude_settings.claude_synced_account_folder(run) for _ in range(3)] == ["o_a"] * 3
    assert len([r for r in reads if r == path]) == 1
    _write(path, json.dumps({"oauthAccount": {"organizationUuid": "o", "accountUuid": "second"}}))
    assert claude_settings.claude_synced_account_folder(RunContext()) == "o_second"
