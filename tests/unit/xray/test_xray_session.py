"""The session view built from the transcript fixtures: its nodes, sources, funnel and the files a session lists."""

from __future__ import annotations

import json
import os
import shutil
import time
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.discovery.agent_discovery import claude_project_dir
from reporails_cli.core.eventbus.adapters.claude_transcript import ClaudeTranscriptAdapter
from reporails_cli.core.eventbus.transcript import read_transcript
from reporails_cli.core.platform.config import claude_settings
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonObject
from reporails_cli.core.platform.dto.events import EventRecord, TranscriptCursor
from reporails_cli.core.platform.dto.xray import SessionPick, XrayCheck, XrayView
from reporails_cli.core.platform.dto.xray_build import Frame
from reporails_cli.core.platform.dto.xray_sources import FindingTally, HookDetail
from reporails_cli.core.xray import session as xray_session
from reporails_cli.core.xray.graph.build import build_graph
from reporails_cli.core.xray.graph.hook_sources import hook_sources
from reporails_cli.core.xray.session import XraySession
from tests.unit.xray.test_xray_graph import rec

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "eventbus" / "transcript"
RUNNING = XrayCheck("running", None)
TOP_KEYS = {
    "version", "session", "project", "started_at", "length_s", "picked", "model", "window", "adapter", "price_list",
    "nodes", "edges", "sources", "stations", "track", "session_cost", "workflows", "funnel", "facts", "check",
    "refusals", "not_known",
}  # fmt: skip
HANDOFFS = "2.1.309-handoffs"
NEW_TURN = (
    {
        "type": "system",
        "timestamp": "2026-10-17T16:54:50.000Z",
        "sessionId": "s",
        "subtype": "turn_duration",
        "durationMs": 10,
    },
    {
        "type": "assistant",
        "timestamp": "2026-10-17T16:55:10.000Z",
        "sessionId": "s",
        "message": {
            "id": "msg_new",
            "role": "assistant",
            "content": [],
            "usage": {"input_tokens": 3, "cache_creation_input_tokens": 100, "cache_read_input_tokens": 30000},
        },
    },
)


def _project(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    (root / ".claude" / "skills" / "demo").mkdir(parents=True)
    (root / ".claude" / "agents").mkdir()
    (root / "sub").mkdir()
    (root / "CLAUDE.md").write_text("# Rules\n\nRun `pytest` before committing every change.\n" * 2)
    (root / "sub" / "CLAUDE.md").write_text("# Sub\n\nKeep `sub/` small.\n")
    skill = "---\nname: demo\ndescription: Demo.\n---\n\n# Demo\n"
    (root / ".claude" / "skills" / "demo" / "SKILL.md").write_text(skill)
    agent = "---\nname: helper\ndescription: Helps.\n---\n\n# Helper\n"
    (root / ".claude" / "agents" / "helper.md").write_text(agent)
    hooks = {"hooks": {"PreToolUse": [{"matcher": "Read", "hooks": [{"type": "command", "command": "true"}]}]}}
    (root / ".claude" / "settings.json").write_text(json.dumps(hooks))
    return root


def _session(tmp_path: Path, version: str, root: Path) -> XraySession:
    """A session over a copy of the fixture whose paths point into `root`."""
    copy = tmp_path / version
    shutil.copytree(FIXTURES / version, copy)
    long_ago = time.time() - 2 * 24 * 3600
    for file in copy.rglob("*.jsonl"):
        file.write_text(
            file.read_text(encoding="utf-8").replace("/work/proj", json.dumps(str(root))[1:-1]), encoding="utf-8"
        )
        os.utime(file, (long_ago, long_ago))
    return XraySession(root, copy / "session.jsonl")


def _append_turn(tmp_path: Path, version: str) -> None:
    with (tmp_path / version / "session.jsonl").open("a") as handle:
        for row in NEW_TURN:
            handle.write(json.dumps(row) + "\n")


def _tally(count: int) -> FindingTally:
    return FindingTally(count, {"error": 0, "warning": count, "info": 0})


def _view(session: XraySession, findings: dict[str, FindingTally] | None = None) -> XrayView:
    session.refresh(RunContext().now())
    return session.view(RunContext(), findings or {}, RUNNING, "newest")


def _handoffs(tmp_path: Path) -> XrayView:
    return _view(_session(tmp_path, HANDOFFS, _project(tmp_path)))


def test_refresh_reports_growth_and_the_version_rises_with_the_view_the_growth_changes(tmp_path: Path) -> None:
    session = _session(tmp_path, "2.1.301", _project(tmp_path))
    assert session.version == 0
    assert session.refresh(RunContext().now()) is True
    version = session.view(RunContext(), {}, RUNNING, "newest").version
    assert session.refresh(RunContext().now()) is False
    assert session.view(RunContext(), {}, RUNNING, "newest").version == version
    before = session.view(RunContext(), {}, RUNNING, "newest").nodes[0].detail
    _append_turn(tmp_path, "2.1.301")
    assert session.refresh(RunContext().now()) is True
    grown = session.view(RunContext(), {}, RUNNING, "newest")
    assert grown.version == version + 1
    after = grown.nodes[0].detail
    assert len(after.series) == len(before.series) + 1 and after.series[-1][1] == 30103
    assert session.refresh(RunContext().now()) is False


def test_a_session_with_no_records_is_an_empty_view(tmp_path: Path) -> None:
    session = XraySession(_project(tmp_path), tmp_path / "missing.jsonl")
    assert session.refresh(RunContext().now()) is False
    view = session.view(RunContext(), {}, RUNNING, "newest")
    assert view.info.length_s is None and view.edges == ()
    (main,) = view.nodes
    assert (main.id, main.end, main.tree.children, main.detail.series) == ("main", 0.0, (), ())


def test_a_brief_is_given_only_for_a_subagent_the_records_name(tmp_path: Path) -> None:
    session = _session(tmp_path, "2.1.308-harness", _project(tmp_path))
    session.refresh(RunContext().now())
    assert session.brief("abrief0000000001") == "PLACEHOLDER-TEXT-19"
    assert session.brief("nosuchagent") is None
    assert session.brief("../../../etc/passwd") is None


def test_a_source_is_listed_when_the_harness_listing_names_it_and_the_funnel_counts_it(tmp_path: Path) -> None:
    view = _view(_session(tmp_path, "2.1.310-listing", _project(tmp_path)))
    skill = next(s for s in view.sources if s.name == "demo")
    assert (skill.availability, skill.had_by) == ("listed", ())
    rows = {row.kind: row for row in view.verdict.funnel}
    # Rows carry source kinds only: a command folds into the skill row.
    assert list(rows) == ["instructions", "skill", "agent", "hook"]
    assert (rows["hook"].on_disk, rows["hook"].loaded) == (1, 0)
    assert (rows["skill"].advertised, rows["skill"].loaded, rows["skill"].used) == (1, 0, 0)
    assert rows["instructions"].loaded == 1 and rows["instructions"].used is None


def test_a_prompt_text_is_given_only_for_a_prompt_the_records_name(tmp_path: Path) -> None:
    session = _session(tmp_path, "2.1.309-turns", _project(tmp_path))
    session.refresh(RunContext().now())
    main = next(node for node in session.view(RunContext(), {}, RUNNING, "newest").nodes if node.id == "main")
    typed = main.detail.prompts
    assert typed and session.prompt(typed[0].id) is not None
    assert session.prompt("nosuchprompt") is None


def _touch(session: Path, age_s: float) -> None:
    moment = time.time() - age_s
    for file in [session, *session.with_suffix("").rglob("*.jsonl")]:
        os.utime(file, (moment, moment))


def _agents_without_result(view: XrayView) -> set[str | None]:
    return {edge.outcome for edge in view.edges if edge.child.startswith("abbb0")}


def _excluding_sub(tmp_path: Path) -> XraySession:
    root = _project(tmp_path)
    (root / ".ails").mkdir()
    (root / ".ails" / "config.yml").write_text("exclude_dirs:\n  - sub\n")
    session = _session(tmp_path, "2.1.301", root)
    session.refresh(RunContext().now())
    return session


def test_a_hook_that_fired_without_adding_to_the_context_counts_as_fired(tmp_path: Path) -> None:
    view = _view(_session(tmp_path, "2.1.309-turns", _project(tmp_path)))
    hook = next(source for source in view.sources if source.id == "hook:PreToolUse:Read")
    assert hook.had_by == ()
    assert hook.availability == "loaded"
    (row,) = [row for row in view.verdict.funnel if row.kind == "hook"]
    # The firing names no command and the project declares one handler for it, so that handler ran too.
    assert (row.loaded, row.on_disk) == (6, 6)
    assert not [source for source in view.sources if source.id.startswith("hook:declared:")]


def test_a_summary_id_with_a_non_ascii_digit_is_no_summary_not_an_error(tmp_path: Path) -> None:
    session = _session(tmp_path, HANDOFFS, _project(tmp_path))
    session.refresh(RunContext().now())
    session._transcript.append(rec("post_compact", 1, source="auto"))
    assert session.summary(":²") is None


# --- the view is rebuilt only when an input of it changed -------------------------------------------------------


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A home of its own, so no setting or session of the machine's user reaches the view."""
    folder = tmp_path / "home"
    (folder / ".claude").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(folder))
    return folder


def _count_builds(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """One entry for each time the view builds its graph."""
    builds: list[int] = []

    def counting(*args: object, **kwargs: object) -> object:
        builds.append(1)
        return build_graph(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("reporails_cli.core.xray.session.build_graph", counting)
    return builds


def _poll(
    session: XraySession,
    findings: dict[str, FindingTally] | None = None,
    check: XrayCheck = RUNNING,
    picked: SessionPick = "newest",
) -> XrayView:
    session.refresh(RunContext().now())
    return session.view(RunContext(), findings or {}, check, picked)


def _grow(root: Path, tmp_path: Path) -> dict[str, object]:
    _append_turn(tmp_path, "2.1.301")
    return {}


def _new_findings(root: Path, tmp_path: Path) -> dict[str, object]:
    return {"findings": {"CLAUDE.md": _tally(2)}}


def _new_check(root: Path, tmp_path: Path) -> dict[str, object]:
    return {"check": XrayCheck("done", None)}


def _new_pick(root: Path, tmp_path: Path) -> dict[str, object]:
    return {"picked": "named"}


def _edit_a_listed_file(root: Path, tmp_path: Path) -> dict[str, object]:
    (root / "sub" / "CLAUDE.md").write_text("# Sub\n\nKeep `sub/` small, and say so twice over.\n")
    return {}


def _edit_the_settings(root: Path, tmp_path: Path) -> dict[str, object]:
    hooks = {"hooks": {"PreToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "false"}]}]}}
    (root / ".claude" / "settings.json").write_text(json.dumps(hooks))
    return {}


@pytest.mark.parametrize(
    "change",
    [
        pytest.param(_grow, id="a-record-arrived"),
        pytest.param(_new_findings, id="findings"),
        pytest.param(_new_check, id="launch-check"),
        pytest.param(_new_pick, id="pick"),
        pytest.param(_edit_a_listed_file, id="a-listed-file-edited"),
        pytest.param(_edit_the_settings, id="a-settings-file-edited"),
    ],
)
def test_each_input_of_the_view_that_changes_gives_a_view_built_again(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch, change: Callable[[Path, Path], dict[str, object]]
) -> None:
    builds = _count_builds(monkeypatch)
    root = _project(tmp_path)
    session = _session(tmp_path, "2.1.301", root)
    first = _poll(session)
    second = _poll(session, **change(root, tmp_path))  # type: ignore[arg-type]
    assert len(builds) == 2 and second is not first and second.version == first.version + 1


# --- the settings and the other sessions are read lightly -------------------------------------------------------


def _hook_row(label: str, command: str, uuid: str, event: str = "PreToolUse") -> str:
    attachment = {
        "type": "hook_success",
        "hookName": label,
        "hookEvent": event,
        "exitCode": 0,
        "durationMs": 3,
        "stdout": "",
        "stderr": "",
        "content": "",
        "command": command,
    }
    row = {"type": "attachment", "timestamp": "2026-10-17T16:54:55.000Z", "sessionId": "s", "uuid": uuid}
    return json.dumps({**row, "attachment": attachment}) + "\n"


def _earlier_session(root: Path, name: str, *rows: str) -> Path:
    folder = claude_project_dir(RunContext().home().user_home, root)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{name}.jsonl"
    path.write_text("".join(rows), encoding="utf-8")
    return path


def _other_rows() -> list[str]:
    """The rows of a real transcript shape that carry no hook: the fixture's."""
    return [line + "\n" for line in (FIXTURES / "2.1.301" / "session.jsonl").read_text("utf-8").splitlines()]


def test_the_settings_files_are_read_once_for_a_view_however_many_hook_configs_it_has(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "proj"
    (root / ".claude").mkdir(parents=True)
    hooks = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "true"}]}]}}
    configs = (
        root / ".claude" / "settings.json",
        root / ".claude" / "settings.local.json",
        home / ".claude" / "settings.json",
    )
    for config in configs:
        config.write_text(json.dumps(hooks))
    frame = Frame(
        0.0, RunContext().home().anchors(root), {}, {}, {}, False, RunContext().expand_user, settings_files=configs
    )
    reads: Counter[Path] = Counter()
    real_read = claude_settings._read_json

    def counting(path: Path, *, strict: bool = False) -> JsonObject:
        reads[path] += 1
        return real_read(path, strict=strict)

    monkeypatch.setattr(claude_settings, "_read_json", counting)
    sources = hook_sources(RunContext().claude().hooks_switch(frame.anchors.root), [], [], frame)
    declared = [e for e in sources if isinstance(e.detail, HookDetail)]
    assert len(declared) == 3
    assert reads and max(reads.values()) == 1


def test_an_earlier_session_is_read_for_its_hook_rows_only(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _project(tmp_path)
    others = _other_rows() * 25
    path = _earlier_session(root, "previous", *others, _hook_row("PreToolUse:Read", "true", "h1"), *others)
    resolved: list[object] = []
    real_resolve = ClaudeTranscriptAdapter.resolve_row

    def counting(self: ClaudeTranscriptAdapter, row: JsonObject, *args: object) -> list[EventRecord]:
        resolved.append(row)
        return real_resolve(self, row, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(ClaudeTranscriptAdapter, "resolve_row", counting)
    found = xray_session._latest_firings(RunContext().now(), path)
    assert [item.firing.command for item in found] == ["true"]
    assert len(resolved) == 1


def test_an_earlier_sessions_only_firing_in_its_first_bytes_is_found_however_long_the_session_is(
    tmp_path: Path, home: Path
) -> None:
    root = _project(tmp_path)
    filler = json.dumps({"type": "user", "uuid": "f", "message": {"role": "user", "content": "x" * 1000}}) + "\n"
    path = _earlier_session(root, "previous", _hook_row("SessionStart:startup", "echo hi", "h1", "SessionStart"))
    with path.open("a", encoding="utf-8") as handle:
        handle.write(filler * 12_000)
    assert path.stat().st_size > 9 * 1024 * 1024
    found = xray_session._latest_firings(RunContext().now(), path)
    assert [item.firing.command for item in found] == ["echo hi"]


def test_only_the_newest_other_sessions_are_read_up_to_the_cap(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _project(tmp_path)
    now = time.time()
    for age, name in enumerate(("fresh", "recent", "old", "older")):
        path = _earlier_session(root, name, _hook_row("PreToolUse:Read", name, name))
        os.utime(path, (now - age * 100, now - age * 100))
    monkeypatch.setattr(xray_session, "EARLIER_SESSIONS", 2)
    earlier = xray_session._EarlierSessions(root, tmp_path / "own.jsonl")
    earlier._read_gained(RunContext())
    assert {item.session for item in earlier.found().firings} == {"fresh", "recent"}


def test_a_hook_only_read_finds_what_a_full_read_finds_of_every_fixture_session() -> None:
    for session_file in sorted(FIXTURES.glob("*/session.jsonl")):
        everything, _ = read_transcript(RunContext().now(), "claude", session_file, TranscriptCursor())
        hooks, _ = read_transcript(RunContext().now(), "claude", session_file, TranscriptCursor(), hooks_only=True)
        assert [r.hook for r in hooks] == [r.hook for r in everything if r.hook is not None], session_file


# --- a call's label names its path the way the call gave it ------------------------------------------------------


def _path_call_rows(calls: tuple[tuple[str, str, dict[str, str]], ...]) -> list[dict[str, object]]:
    """One assistant row with the tool call and one user row with its result, for each of `calls`."""
    rows: list[dict[str, object]] = []
    usage = {"input_tokens": 2, "cache_creation_input_tokens": 300, "cache_read_input_tokens": 1000, "output_tokens": 5}
    for n, (use_id, name, tool_input) in enumerate(calls):
        base = {"sessionId": "11111111-2222-3333-4444-555555555555", "version": "2.1.309", "cwd": "/work/proj"}
        call = {"type": "tool_use", "id": use_id, "name": name, "input": tool_input, "caller": {"type": "direct"}}
        reply = {"id": f"msg_{use_id}", "role": "assistant", "model": "claude-sonnet-5-5", "usage": usage}
        rows.append(
            {
                **base,
                "type": "assistant",
                "timestamp": f"2026-10-31T10:01:00.{600 + 80 * n:03d}Z",
                "message": {**reply, "content": [call]},
            }
        )
        result = {"type": "tool_result", "tool_use_id": use_id, "content": "ok"}
        rows.append(
            {
                **base,
                "type": "user",
                "timestamp": f"2026-10-31T10:01:00.{640 + 80 * n:03d}Z",
                "message": {"role": "user", "content": [result]},
            }
        )
    return rows


def _labels_with(node: object, words: tuple[str, ...]) -> set[str]:
    """Every `label` string in the plain data `node` that holds one of `words`."""
    if isinstance(node, dict):
        own = {v for k, v in node.items() if k == "label" and isinstance(v, str) and any(w in v for w in words)}
        return own.union(*(_labels_with(v, words) for v in node.values()))
    if isinstance(node, list):
        return set().union(*(_labels_with(v, words) for v in node))
    return set()


def test_a_same_size_edit_changes_the_stamp_where_the_change_time_is_the_creation_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On Windows `st_ctime_ns` is the creation time, so an edit moves only the modified time."""
    target = tmp_path / "CLAUDE.md"
    target.write_text("one", encoding="utf-8")

    def windows_like(modified_ns: int) -> Callable[..., SimpleNamespace]:
        return lambda *_args, **_kwargs: SimpleNamespace(
            st_mode=0o100666, st_mtime_ns=modified_ns, st_ctime_ns=1_700_000_000_000_000_000, st_size=3
        )

    monkeypatch.setattr(Path, "stat", windows_like(1_700_000_100_000_000_000))
    before = xray_session._stat_of(target)
    monkeypatch.setattr(Path, "stat", windows_like(1_700_000_200_000_000_000))
    assert xray_session._stat_of(target) != before
