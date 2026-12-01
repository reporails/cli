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


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_agents_md_beside_claude_md_is_skipped(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    _write(root / "AGENTS.md")
    out = expected_loads(RunContext(), root)
    assert _by_name(out["files"], root)["CLAUDE.md"]["file_type"] == "main"
    assert "AGENTS.md" not in _by_name(out["files"], root)
    skipped = _by_name(out["skipped"], root)["AGENTS.md"]
    assert skipped["reason"] == "claude_md_present"
    assert skipped["setting"] == "claude-md-or-agents-md"
    assert skipped["file_type"] == "agents_md"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_lone_agents_md_loads_at_session_start(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "AGENTS.md")
    out = expected_loads(RunContext(), root)
    entry = _by_name(out["files"], root)["AGENTS.md"]
    assert (entry["file_type"], entry["loading"], entry["precedence"]) == ("agents_md", "session_start", "project")
    assert out["skipped"] == []


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_and_mode_loads_both(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    _write(root / "AGENTS.md")
    _mode("claude-md-and-agents-md")
    out = expected_loads(RunContext(), root)
    assert {"CLAUDE.md", "AGENTS.md"} <= set(_by_name(out["files"], root))
    assert out["skipped"] == []


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_claude_md_mode_skips_agents_md_as_setting_off(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "AGENTS.md")
    _mode("claude-md")
    skipped = _by_name(expected_loads(RunContext(), root)["skipped"], root)["AGENTS.md"]
    assert (skipped["reason"], skipped["setting"]) == ("setting_off", "claude-md")


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_agents_dir_is_never_read(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    _write(root / ".agents" / "AGENTS.md")
    skipped = _by_name(expected_loads(RunContext(), root)["skipped"], root)
    assert skipped[".agents/AGENTS.md"]["reason"] == "never_read"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_nested_agents_md_beside_its_own_claude_md_is_skipped(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "sub" / "AGENTS.md")
    _write(root / "sub" / "CLAUDE.md")
    _write(root / "other" / "AGENTS.md")
    out = expected_loads(RunContext(), root)
    assert _by_name(out["skipped"], root)["sub/AGENTS.md"]["reason"] == "subdir_has_claude_md"
    loaded = _by_name(out["files"], root)["other/AGENTS.md"]
    assert (loaded["file_type"], loaded["loading"]) == ("nested_context", "on_demand")


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_config_surfaces_are_not_listed(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    _write(root / ".claude" / "settings.json", "{}")
    _write(root / ".claude" / "rules" / "style.md")
    names = set(_by_name(expected_loads(RunContext(), root)["files"], root))
    assert names == {"CLAUDE.md", ".claude/rules/style.md"}


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_command_prints_one_json_object(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    result = runner.invoke(app, ["expected-loads", str(root), "--agent", "claude"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert list(data) == ["version", "agent", "root", "event_log_dir", "files", "invocable", "skipped", "aliases"]
    assert data["version"] == 1
    assert data["agent"] == "claude"
    assert data["event_log_dir"] == str(Path.home() / ".reporails" / "xray")
    assert set(data["files"][0]) == {"path", "file_type", "loading", "precedence", "label"}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_agents_md_linked_to_claude_md_is_reported_as_that_file(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    _write(root / "sub" / "CLAUDE.md")
    _write(root / "sub2" / "CLAUDE.md")
    _write(root / "sub2" / "AGENTS.md")
    _write(root / "sub3" / "CLAUDE.md")
    _write(root / "sub3" / "notes.md", "# Other\n")
    try:
        (root / "AGENTS.md").symlink_to("CLAUDE.md")
        (root / "sub" / "AGENTS.md").symlink_to("CLAUDE.md")
        (root / "sub3" / "AGENTS.md").symlink_to("notes.md")
    except OSError:
        pytest.skip("symlinks cannot be created here")
    out = expected_loads(RunContext(), root)
    resolved = root.resolve()
    assert out["aliases"] == [
        {"path": str(resolved / "AGENTS.md"), "same_as": str(resolved / "CLAUDE.md"), "how": "link"},
        {
            "path": str(resolved / "sub" / "AGENTS.md"),
            "same_as": str(resolved / "sub" / "CLAUDE.md"),
            "how": "link",
        },
    ]
    skipped = {Path(i["path"]).relative_to(resolved).as_posix(): i["reason"] for i in out["skipped"]}
    assert skipped == {"sub2/AGENTS.md": "claude_md_present", "sub3/AGENTS.md": "claude_md_present"}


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


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_claude_md_linking_to_regular_agents_md_makes_agents_md_an_alias(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "AGENTS.md")
    _link(root / "CLAUDE.md", "AGENTS.md")
    out = expected_loads(RunContext(), root)
    assert _alias_names(out, root) == {"AGENTS.md": "CLAUDE.md"}
    assert out["skipped"] == []


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_agents_md_linking_to_claude_local_md_is_an_alias(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.local.md")
    _link(root / "AGENTS.md", "CLAUDE.local.md")
    out = expected_loads(RunContext(), root)
    assert _alias_names(out, root) == {"AGENTS.md": "CLAUDE.local.md"}


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.skipif(
    sys.platform == "win32", reason="a linked AGENTS.md whose target sits in a left-out folder is not listed on Windows"
)
def test_agents_md_linking_into_agents_dir_or_excluded_folder_stays_skipped(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    _write(root / ".agents" / "CLAUDE.md", "# Other\n")
    _write(root / "node_modules" / "pkg" / "CLAUDE.md", "# Another\n")
    _link(root / "AGENTS.md", ".agents/CLAUDE.md")
    _link(root / "a" / "AGENTS.md", "../node_modules/pkg/CLAUDE.md")
    out = expected_loads(RunContext(), root)
    assert out["aliases"] == []
    assert _skipped_reasons(out, root) == {"AGENTS.md": "claude_md_present", "a/AGENTS.md": "claude_md_present"}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_links_to_one_file_are_each_reported_under_their_own_name(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    _link(root / "AGENTS.md", "CLAUDE.md")
    _link(root / ".claude" / "AGENTS.md", "../CLAUDE.md")
    assert _alias_names(expected_loads(RunContext(), root), root) == {
        "AGENTS.md": "CLAUDE.md",
        ".claude/AGENTS.md": "CLAUDE.md",
    }


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_agents_md_excluded_in_config_is_not_reported_as_skipped(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    _write(root / "AGENTS.md")
    _write(root / "legacy" / "AGENTS.md")
    _write(
        root / ".ails" / "config.yml",
        'schema_version: "0.1.0"\nsurfaces:\n  claude.agents_md:\n    exclude: ["legacy/**"]\n',
    )
    assert set(_skipped_reasons(expected_loads(RunContext(), root), root)) == {"AGENTS.md"}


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
@pytest.mark.subsys_classify
@pytest.mark.parametrize("plugin_id", ["agents-md@builtin", "cc-plugin-agents-md@builtin"])
def test_managed_only_leaves_out_what_claude_leaves_out_at_launch(tmp_path: Path, plugin_id: str) -> None:
    root = _project(tmp_path)
    _managed_only_project(root)
    _mode("managed-only", plugin_id)
    out = expected_loads(RunContext(), root)
    assert out["aliases"] == []
    files = _by_name([i for i in out["files"] if Path(i["path"]).is_relative_to(root)], root)
    assert {k: v["loading"] for k, v in files.items()} == {
        "sub/CLAUDE.md": "on_demand",
        "sub/.claude/rules/x.md": "on_demand",
        ".claude/rules/scoped.md": "on_demand",
    }
    assert not _home_items(out["files"])
    skipped = _by_name([i for i in out["skipped"] if Path(i["path"]).is_relative_to(root)], root)
    assert {k: (v["reason"], v["setting"]) for k, v in skipped.items()} == dict.fromkeys(
        ("CLAUDE.md", "CLAUDE.local.md", ".claude/rules/style.md", "AGENTS.md"), ("setting_off", "managed-only")
    )
    assert (skipped[".claude/rules/style.md"]["file_type"], skipped["AGENTS.md"]["file_type"]) == ("rules", "agents_md")
    home = _home_items(out["skipped"])
    assert {k: (v["reason"], v["file_type"]) for k, v in home.items()} == {
        "CLAUDE.md": ("setting_off", "main"),
        "rules/pref.md": ("setting_off", "rules"),
    }


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_claude_md_mode_keeps_every_instruction_file_loaded(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    _write(root / ".claude" / "rules" / "style.md")
    _mode("claude-md", "cc-plugin-agents-md@builtin")
    out = expected_loads(RunContext(), root)
    names = set(_by_name([i for i in out["files"] if Path(i["path"]).is_relative_to(root)], root))
    assert {"CLAUDE.md", ".claude/rules/style.md"} <= names
    assert out["skipped"] == []


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_empty_files_are_not_expected_to_load(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md", "")
    _write(root / ".claude" / "rules" / "blank.md", " \n\n")
    (root / ".claude" / "rules" / "bom.md").write_bytes(b"\xef\xbb\xbf\n")
    _write(root / ".claude" / "rules" / "fmonly.md", "---\npaths: src/**\n---\n")
    _write(root / ".claude" / "rules" / "real.md")
    out = expected_loads(RunContext(), root)
    names = set(_by_name([i for i in out["files"] if Path(i["path"]).is_relative_to(root)], root))
    assert names == {".claude/rules/real.md"}
    assert not [i for i in out["skipped"] if Path(i["path"]).is_relative_to(root)]


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_user_instruction_files_are_listed_with_their_loading(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    _write(Path.home() / ".claude" / "CLAUDE.md")
    _write(Path.home() / ".claude" / "rules" / "pref.md")
    _write(Path.home() / ".claude" / "rules" / "scoped.md", "---\npaths:\n  - src/**\n---\n\nUse type hints.\n")
    out = expected_loads(RunContext(), root)
    home = _home_items(out["files"])
    assert {k: (v["file_type"], v["loading"], v["precedence"]) for k, v in home.items()} == {
        "CLAUDE.md": ("main", "session_start", "user"),
        "rules/pref.md": ("rules", "session_start", "user"),
        "rules/scoped.md": ("rules", "on_demand", "user"),
    }


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_no_candidates_reads_no_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from reporails_cli.core.discovery import read_gates
    from reporails_cli.core.platform.config.claude_settings import ClaudeSettings

    def boom(_self: ClaudeSettings, _root: Path) -> str:
        raise AssertionError("settings read for an empty input")

    monkeypatch.setattr(ClaudeSettings, "claude_instruction_files_mode", boom)
    reads = read_gates.claude_agents_md_reads(RunContext(), [], tmp_path)
    assert (reads.kept, reads.skipped, reads.aliases) == ([], [], [])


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


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_skipped_agents_md_names_the_plain_claude_md_that_caused_it(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    _write(root / "AGENTS.md")
    assert _causes(expected_loads(RunContext(), root), root) == {"AGENTS.md": str(root / "CLAUDE.md")}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_skipped_agents_md_names_a_dot_claude_claude_md(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / ".claude" / "CLAUDE.md")
    _write(root / "AGENTS.md")
    assert _causes(expected_loads(RunContext(), root), root) == {"AGENTS.md": str(root / ".claude" / "CLAUDE.md")}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_subfolder_agents_md_names_the_claude_local_md_beside_it(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "sub" / "CLAUDE.local.md")
    _write(root / "sub" / "AGENTS.md")
    _write(root / "AGENTS.md")
    out = expected_loads(RunContext(), root)
    assert _causes(out, root) == {"sub/AGENTS.md": str(root / "sub" / "CLAUDE.local.md")}
    assert _by_name(out["skipped"], root)["sub/AGENTS.md"]["reason"] == "subdir_has_claude_md"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_agents_md_below_a_parent_folders_claude_md_names_that_file(tmp_path: Path) -> None:
    _write(tmp_path / "CLAUDE.md")
    root = _project(tmp_path)
    _write(root / "AGENTS.md")
    out = expected_loads(RunContext(), root)
    assert _causes(out, root) == {"AGENTS.md": str(tmp_path / "CLAUDE.md")}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_skip_without_a_claude_file_has_no_cause(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "AGENTS.md")
    _write(root / ".agents" / "AGENTS.md")
    _mode("claude-md")
    assert set(_causes(expected_loads(RunContext(), root), root).values()) == {None}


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
def test_sessions_older_than_thirty_days_are_removed_whole(tmp_path: Path) -> None:
    folder = _xray()
    _log(folder, "stale", 0, 45)
    _log(folder, "stale", 1, 5)  # the newest file keeps the session
    _log(folder, "dead", 0, 31)
    _log(folder, "dead", 1, 40)
    _log(folder, "fresh", 0, 29)
    expected_loads(RunContext(), _project(tmp_path))
    assert sorted(p.name.split(".")[0] for p in folder.iterdir()) == ["fresh", "stale", "stale"]


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_cleanup_period_days_shortens_the_retention(tmp_path: Path) -> None:
    _write(Path.home() / ".claude" / "settings.json", json.dumps({"cleanupPeriodDays": 3}))
    folder = _xray()
    _log(folder, "old", 0, 4)
    _log(folder, "new", 0, 2)
    expected_loads(RunContext(), _project(tmp_path))
    assert [p.name.split(".")[0] for p in folder.iterdir()] == ["new"]


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_cleanup_period_days_never_lengthens_the_retention(tmp_path: Path) -> None:
    _write(Path.home() / ".claude" / "settings.json", json.dumps({"cleanupPeriodDays": 90}))
    folder = _xray()
    _log(folder, "old", 0, 40)
    expected_loads(RunContext(), _project(tmp_path))
    assert list(folder.iterdir()) == []


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_oversize_folder_loses_oldest_sessions_first(tmp_path: Path) -> None:
    mb = 1024 * 1024
    folder = _xray()
    _log(folder, "a", 0, 20, 40 * mb)
    _log(folder, "a", 1, 19, 10 * mb)
    _log(folder, "b", 0, 10, 40 * mb)
    _log(folder, "c", 0, 1, 40 * mb)  # 130 MB in all
    expected_loads(RunContext(), _project(tmp_path))
    assert sorted(p.name.split(".")[0] for p in folder.iterdir()) == ["b", "c"]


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


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no POSIX file modes")
def test_missing_folder_is_created_private(tmp_path: Path) -> None:
    expected_loads(RunContext(), _project(tmp_path))
    assert stat.S_IMODE(_xray().stat().st_mode) == 0o700


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_unusable_log_folder_leaves_the_answer_unchanged(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    before = _answer(root)
    _xray().rmdir()
    _write(_xray(), "a file where the folder should be")
    assert _answer(root) == before
    assert _xray().read_text() == "a file where the folder should be"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_unreadable_entry_leaves_the_answer_unchanged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    before = _answer(root)
    log = _log(_xray(), "s", 0, 1)
    real = Path.chmod

    def refuse(self: Path, *args: object, **kwargs: object) -> None:
        if self == log:
            raise PermissionError(self)
        real(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "chmod", refuse)
    assert _answer(root) == before


def _how_by_name(out: dict, root: Path) -> dict[str, str]:
    resolved = root.resolve()
    return {Path(a["path"]).relative_to(resolved).as_posix(): a["how"] for a in out["aliases"]}


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.parametrize(
    ("agents_text", "how", "skipped"),
    [
        ("# Notes\n\nRun the tests.\n", "copy", {}),
        ("# Notes\n\nRun the tests!\n", None, {"AGENTS.md": "claude_md_present"}),
        (None, "link", {}),
    ],
    ids=["copy", "near-copy", "link"],
)
def test_agents_md_reaching_claude_through_claude_md_is_an_alias_with_how(
    tmp_path: Path, agents_text: str | None, how: str | None, skipped: dict[str, str]
) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md")
    if agents_text is None:
        _link(root / "AGENTS.md", "CLAUDE.md")
    else:
        _write(root / "AGENTS.md", agents_text)
    out = expected_loads(RunContext(), root)
    assert _how_by_name(out, root) == ({} if how is None else {"AGENTS.md": how})
    assert _skipped_reasons(out, root) == skipped


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.parametrize("reason", ["claude_md_present", "setting_off", "never_read"])
@pytest.mark.parametrize("same_text", [True, False])
def test_agents_md_with_the_text_of_a_read_claude_md_is_a_copy_whatever_the_skip_reason(
    tmp_path: Path, reason: str, same_text: bool
) -> None:
    root = _project(tmp_path)
    claude_text = "# Notes\n\nRun the tests.\n"
    _write(root / "CLAUDE.md", claude_text)
    agents = Path(".agents/AGENTS.md") if reason == "never_read" else Path("AGENTS.md")
    _write(root / agents, claude_text if same_text else claude_text + "Also lint.\n")
    if reason == "setting_off":
        _mode("claude-md")
    out = expected_loads(RunContext(), root)
    if same_text:
        assert _alias_names(out, root) == {agents.as_posix(): "CLAUDE.md"}
        assert {a["how"] for a in out["aliases"]} == {"copy"}
        assert _skipped_reasons(out, root) == {}
    else:
        assert out["aliases"] == []
        assert _skipped_reasons(out, root) == {agents.as_posix(): reason}


_SHARED = "# Shared\n\n- Write tests.\n"


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_agents_md_is_not_a_copy_of_a_claude_md_that_loads_only_in_a_subfolder(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md", "# Root\n\n- Use pnpm.\n")
    _write(root / "AGENTS.md", _SHARED)
    _write(root / "pkg" / "CLAUDE.md", _SHARED)
    out = expected_loads(RunContext(), root)
    assert out["aliases"] == []
    assert _skipped_reasons(out, root) == {"AGENTS.md": "claude_md_present"}
    causes = {k: v["cause"] for k, v in _by_name(out["skipped"], root).items()}
    assert causes == {"AGENTS.md": str(root.resolve() / "CLAUDE.md")}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_subfolder_agents_md_is_a_copy_of_the_claude_md_beside_it(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "pkg" / "CLAUDE.md", _SHARED)
    _write(root / "pkg" / "AGENTS.md", _SHARED)
    out = expected_loads(RunContext(), root)
    assert _alias_names(out, root) == {"pkg/AGENTS.md": "pkg/CLAUDE.md"}
    assert _how_by_name(out, root) == {"pkg/AGENTS.md": "copy"}


@pytest.mark.unit
@pytest.mark.subsys_classify
@pytest.mark.parametrize("source", ["root", "user"])
def test_agents_md_is_a_copy_of_a_claude_md_that_loads_wherever_it_would(tmp_path: Path, source: str) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md", _SHARED if source == "root" else "# Root\n\n- Use pnpm.\n")
    if source == "user":
        _write(Path.home() / ".claude" / "CLAUDE.md", _SHARED)
    _write(root / "AGENTS.md", _SHARED)
    out = expected_loads(RunContext(), root)
    assert _how_by_name(out, root) == {"AGENTS.md": "copy"}
    assert _skipped_reasons(out, root) == {}
    if source == "user":
        assert out["aliases"][0]["same_as"] == str(Path.home().resolve() / ".claude" / "CLAUDE.md")


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_symlinked_project_root_still_prefers_the_file_that_made_the_agents_md_skip(tmp_path: Path) -> None:
    real = tmp_path / "real"
    _write(real / "CLAUDE.md", _SHARED)
    _write(real / "CLAUDE.local.md", _SHARED)
    _write(real / "AGENTS.md", _SHARED)
    link = tmp_path / "link"
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks cannot be created here")
    out = expected_loads(RunContext(), link)
    assert [Path(a["same_as"]).name for a in out["aliases"]] == ["CLAUDE.md"]


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_project_claude_md_a_subfolder_links_to_stays_the_main_file(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md", "# Root\n- Use pnpm.\n")
    _link(root / "A" / "CLAUDE.md", "../CLAUDE.md")
    _write(root / "AGENTS.md", "# Root\n- Use pnpm.\n")
    out = expected_loads(RunContext(), root)
    files = _by_name(out["files"], root.resolve())
    assert (files["CLAUDE.md"]["file_type"], files["CLAUDE.md"]["loading"]) == ("main", "session_start")
    assert "A/CLAUDE.md" not in files
    assert _alias_names(out, root) == {"AGENTS.md": "CLAUDE.md"}
    assert _how_by_name(out, root) == {"AGENTS.md": "copy"}
    assert out["skipped"] == []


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


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_agents_md_linked_to_an_on_demand_claude_md_stays_skipped(tmp_path: Path) -> None:
    root = _project(tmp_path)
    _write(root / "CLAUDE.md", "# Root\n\n- Use pnpm.\n")
    _write(root / "pkg" / "CLAUDE.md", _SHARED)
    _link(root / "AGENTS.md", "pkg/CLAUDE.md")
    out = expected_loads(RunContext(), root)
    assert out["aliases"] == []
    assert _skipped_reasons(out, root) == {"AGENTS.md": "claude_md_present"}


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_project_claude_md_linking_to_the_user_claude_md_stays_the_project_main_file(tmp_path: Path) -> None:
    root = tmp_path / "deep" / "a" / "b" / "c" / "p"
    _write(Path.home() / ".claude" / "CLAUDE.md", _SHARED)
    _link(root / "CLAUDE.md", str(Path.home() / ".claude" / "CLAUDE.md"))
    out = expected_loads(RunContext(), root)
    files = _by_name(out["files"], root.resolve())
    assert (files["CLAUDE.md"]["file_type"], files["CLAUDE.md"]["precedence"]) == ("main", "project")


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
def test_synced_skills_of_the_signed_in_account_only_are_listed_with_their_label(tmp_path: Path) -> None:
    _write(
        Path.home() / ".claude.json",
        json.dumps({"oauthAccount": {"organizationUuid": "o", "accountUuid": "a"}}),
    )
    _synced("docx", _ACCOUNT)
    _synced("pdf", _ACCOUNT)
    _synced("chrome-browser", "x_y")
    _write(_project(tmp_path) / "CLAUDE.md")
    items = expected_loads(RunContext(), _project(tmp_path), [])["invocable"]
    synced = {i["label"]: i for i in items if "/skills/synced/" in _posix(i["path"])}
    assert set(synced) == {"anthropic-skills:docx", "anthropic-skills:pdf"}
    assert {i["precedence"] for i in synced.values()} == {"synced"}
    assert all(f"/{_ACCOUNT}/" in _posix(i["path"]) for i in synced.values())
    listed = expected_loads(RunContext(), _project(tmp_path), [])["files"]
    assert not [i for i in listed if "/synced/x_y/" in _posix(i["path"])]
    assert [i for i in listed if f"/synced/{_ACCOUNT}/" in _posix(i["path"])]


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_no_signed_in_account_lists_no_synced_skill(tmp_path: Path) -> None:
    _synced("docx", _ACCOUNT)
    _write(_project(tmp_path) / "CLAUDE.md")
    items = expected_loads(RunContext(), _project(tmp_path), [])["invocable"]
    assert not [i for i in items if "/skills/synced/" in _posix(i["path"])]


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
