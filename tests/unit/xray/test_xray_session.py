"""The session view built from the transcript fixtures: its nodes, sources, funnel and the files a session lists."""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.discovery.agent_discovery import claude_project_dir
from reporails_cli.core.eventbus.adapters.claude_transcript import ClaudeTranscriptAdapter
from reporails_cli.core.eventbus.transcript import read_transcript
from reporails_cli.core.platform.config import claude_settings
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonObject, as_list
from reporails_cli.core.platform.dto.events import EventRecord, InstructionLoad, TranscriptCursor
from reporails_cli.core.platform.dto.xray import SessionPick, XrayCheck, XrayView
from reporails_cli.core.platform.dto.xray_build import Frame
from reporails_cli.core.platform.dto.xray_sources import ArtifactFile, FindingTally, HookDetail
from reporails_cli.core.platform.utils.utils import path_key
from reporails_cli.core.xray import session as xray_session
from reporails_cli.core.xray.artifacts import PEEK_LIMIT, agent_file_sizes, artifact_files, build_artifacts
from reporails_cli.core.xray.derive import BYTES_PER_TOKEN
from reporails_cli.core.xray.graph.build import build_graph
from reporails_cli.core.xray.graph.hook_sources import hook_sources
from reporails_cli.core.xray.session import LIVE_WINDOW_S, XraySession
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


def test_the_handoffs_session_reads_as_a_tree_of_agents_with_how_each_ended(tmp_path: Path) -> None:
    view = _handoffs(tmp_path)
    nodes = {node.id[:5]: node for node in view.nodes}
    assert {
        key: (node.tree.parent and node.tree.parent[:5], node.tree.depth, node.tree.descendants)
        for key, node in nodes.items()
    } == {
        "main": (None, 0, 6),
        "aaaa0": ("main", 1, 2),
        "abbb0": ("aaaa0", 2, 1),
        "accc0": ("abbb0", 3, 0),
        "addd0": ("main", 1, 0),
        "aeee0": ("main", 1, 0),
        "afff0": ("main", 1, 0),
    }
    assert {edge.child[:5]: edge.outcome for edge in view.edges} == {
        "aaaa0": "returned",
        "abbb0": "no_handback",
        "accc0": "returned",
        "addd0": "returned",
        "aeee0": "stopped",
        "afff0": "no_handback",
    }
    # C ended on a final text reply, which is what it returned; B ended on a tool call and returned nothing.
    edges = {edge.child[:5]: edge for edge in view.edges}
    assert (edges["accc0"].back, edges["accc0"].back_t) == (len("PLACEHOLDER-TEXT-30") // 4, nodes["accc0"].end)
    assert (edges["abbb0"].back, edges["abbb0"].back_t) == (None, None)
    assert nodes["addd0"].type == "Explore" and nodes["main"].tree.children[0].startswith("aaaa0")


def test_the_handoffs_session_shows_what_the_main_agent_did_on_its_station_and_track(tmp_path: Path) -> None:
    view = _handoffs(tmp_path)
    station = next(item for item in view.stations if item.node == "main")
    assert [(item.server, item.calls) for item in station.mcp] == [
        ("mcp:plugin_docs_server", 3),
        ("mcp:plugin_docs_server", 1),
    ]
    assert [(item.trigger, item.before is not None) for item in station.compactions] == [("manual", True)]
    track = next(item for item in view.tracks if item.node == "main")
    assert [run.count for run in track.failure_runs] == [3]


def test_the_handoffs_session_holds_no_transcript_text(tmp_path: Path) -> None:
    data = _handoffs(tmp_path).to_json()
    assert set(data) == TOP_KEYS
    assert "PLACEHOLDER-TEXT" not in json.dumps(data)


def test_the_vocabulary_lists_the_agent_types_found_on_disk_after_the_built_in_ones(tmp_path: Path) -> None:
    view = _view(_session(tmp_path, "2.1.301", _project(tmp_path)))
    keys = [item.key for item in view.adapter.agent_types]
    assert keys[:5] == ["main", "Explore", "general-purpose", "Plan", "fork"] and keys[5:] == ["helper"]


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


def test_the_version_follows_the_findings_and_the_check_it_is_given(tmp_path: Path) -> None:
    session = _session(tmp_path, "2.1.301", _project(tmp_path))
    session.refresh(RunContext().now())
    version = session.view(RunContext(), {}, RUNNING, "newest").version
    assert session.view(RunContext(), {}, RUNNING, "newest").version == version
    assert session.view(RunContext(), {"CLAUDE.md": _tally(2)}, RUNNING, "newest").version == version + 1
    assert session.view(RunContext(), {"CLAUDE.md": _tally(2)}, RUNNING, "newest").version == version + 1
    assert (
        session.view(RunContext(), {"CLAUDE.md": _tally(2)}, XrayCheck("done", None), "newest").version == version + 2
    )


def test_a_source_lists_what_could_load_with_its_size_findings_and_the_nodes_that_had_it(tmp_path: Path) -> None:
    root = _project(tmp_path)
    view = _view(_session(tmp_path, "2.1.301", root), {"CLAUDE.md": _tally(3)})
    by_id = {source.id: source for source in view.sources}
    main = by_id["CLAUDE.md"]
    assert (main.kind, main.name, main.path, main.availability, main.had_by) == (
        "instructions",
        "CLAUDE.md",
        "CLAUDE.md",
        "loaded",
        ("main", "a45a65cf310da614a"),
    )
    assert main.findings == _tally(3) and main.actionable
    assert main.tokens_est == (root / "CLAUDE.md").stat().st_size // BYTES_PER_TOKEN > 0
    skill = by_id[".claude/skills/demo/SKILL.md"]
    assert (skill.kind, skill.availability, skill.had_by) == ("skill", "on_disk", ())
    # A hook config is no source; an agent definition is one, launched by none here.
    assert not any(source.path and source.path.endswith("settings.json") for source in view.sources)
    helper = next(source for source in view.sources if source.path and source.path.endswith("helper.md"))
    assert (helper.kind, helper.launches, helper.had_by) == ("agent", 0, ())


def test_an_exclude_dirs_edit_between_two_views_shows_on_the_second(tmp_path: Path) -> None:
    root = _project(tmp_path)
    session = _session(tmp_path, "2.1.301", root)
    first = _view(session)
    assert any(source.path == "sub/CLAUDE.md" and not source.excluded.hits for source in first.sources)
    (root / ".ails").mkdir()
    (root / ".ails" / "config.yml").write_text("exclude_dirs:\n  - sub\n", encoding="utf-8")
    second = _view(session)
    assert second.version != first.version
    held = [source for source in second.sources if source.path == "sub/CLAUDE.md"]
    assert not held or all(source.excluded.hits for source in held)


def test_a_skills_supporting_file_is_no_artifact_of_its_own(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / ".claude" / "skills" / "demo" / "reference.md").write_text("# Reference\n\nDetails the demo skill cites.\n")
    kinds = {(Path(a.path).name, a.kind) for a in artifact_files(RunContext(), root, [])}
    assert ("SKILL.md", "skill") in kinds
    assert not any(name == "reference.md" for name, _ in kinds)
    assert [kind for name, kind in kinds if name == "SKILL.md"] == ["skill"]


def test_a_session_with_no_records_is_an_empty_view(tmp_path: Path) -> None:
    session = XraySession(_project(tmp_path), tmp_path / "missing.jsonl")
    assert session.refresh(RunContext().now()) is False
    view = session.view(RunContext(), {}, RUNNING, "newest")
    assert view.info.length_s is None and view.edges == ()
    (main,) = view.nodes
    assert (main.id, main.end, main.tree.children, main.detail.series) == ("main", 0.0, (), ())


def test_the_json_is_plain_data(tmp_path: Path) -> None:
    data: JsonObject = _view(_session(tmp_path, "2.1.301", _project(tmp_path))).to_json()
    assert json.loads(json.dumps(data)) == data


def test_only_a_project_file_that_exists_is_actionable(tmp_path: Path) -> None:
    root = _project(tmp_path)
    memory = tmp_path / "home" / ".claude" / "projects" / "p" / "memory" / "MEMORY.md"
    memory.parent.mkdir(parents=True)
    memory.write_text("# memory\n")
    files = (
        ArtifactFile(str(root / "CLAUDE.md"), "instructions", "project", None, "CLAUDE.md", None, None),
        ArtifactFile(
            str(root / "missing" / "CLAUDE.md"), "instructions", "project", None, "missing/CLAUDE.md", None, None
        ),
        ArtifactFile(
            str(root / ".claude" / "settings.json"), "hook", "project", None, ".claude/settings.json", None, None
        ),
        ArtifactFile(str(memory), "memory", "auto", None, "MEMORY.md", None, None),
    )
    got = [a.actionable for a in build_artifacts(RunContext(), files, {}, root, advertised={})]
    assert got == [True, False, False, False]


def test_a_session_acts_on_only_the_files_its_view_lists(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "notes.txt").write_text("notes\n")
    session = _session(tmp_path, "2.1.301", root)
    assert session.acts_on(RunContext(), "CLAUDE.md") is True
    assert session.acts_on(RunContext(), "notes.txt") is False
    assert session.acts_on(RunContext(), ".claude/settings.json") is False
    assert session.acts_on(RunContext(), "../proj/CLAUDE.md") is False


def test_a_skill_lists_its_entry_file_only(tmp_path: Path) -> None:
    root = _project(tmp_path)
    folder = root / ".claude" / "skills" / "demo"
    (folder / "ref.md").write_text("# ref\n")
    (folder / "deeper").mkdir()
    (folder / "deeper" / "SKILL.md").write_text("# nested\n")
    skills = [
        Path(f.path).relative_to(root).as_posix() for f in artifact_files(RunContext(), root, []) if f.kind == "skill"
    ]
    assert skills == [".claude/skills/demo/SKILL.md"]


def test_the_source_list_carries_user_and_plugin_files_with_their_label_and_kind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _project(tmp_path)
    plugin = tmp_path / "plugins" / "cache" / "p"
    (plugin / "commands").mkdir(parents=True)
    (plugin / "commands" / "go.md").write_text("---\ndescription: Go.\n---\n\n# Go\n")
    registry = {"version": 2, "plugins": {"p@m": [{"scope": "user", "installPath": str(plugin), "version": "1"}]}}
    (tmp_path / "plugins" / "installed_plugins.json").write_text(json.dumps(registry))
    monkeypatch.setenv("CLAUDE_CODE_PLUGIN_CACHE_DIR", str(tmp_path / "plugins"))
    user_skill = Path.home() / ".claude" / "skills" / "mine"
    user_skill.mkdir(parents=True)
    (user_skill / "SKILL.md").write_text("---\nname: mine\ndescription: Mine.\n---\n\n# Mine\n")
    (root / ".claude" / "rules").mkdir()
    (root / ".claude" / "rules" / "style.md").write_text("# Style\n\nUse `ruff` always.\n")
    by_name = {(s.kind, s.name): s for s in _view(_session(tmp_path, "2.1.301", root)).sources}
    assert not by_name[("skill", "mine")].actionable
    # A command folds into the skill kind.
    assert not by_name[("skill", "p:go")].actionable
    assert by_name[("rule", ".claude/rules/style.md")].actionable


def test_a_path_shows_relative_to_the_project_or_the_home_folder(tmp_path: Path) -> None:
    home = Path.home()
    anchors = RunContext().home().anchors(tmp_path)
    assert path_key(str(tmp_path / "a" / "b.md"), anchors) == "a/b.md"
    assert path_key(str(home / ".claude" / "x.md"), anchors) == "~/.claude/x.md"
    assert path_key("/elsewhere/x.md", anchors) == "/elsewhere/x.md"


def test_a_session_peeks_only_a_listed_file_that_is_not_a_hook_config(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "notes.txt").write_text("notes\n")
    session = _session(tmp_path, "2.1.301", root)
    session.refresh(RunContext().now())
    peeked = session.peek(RunContext(), "CLAUDE.md")
    assert peeked is not None and (peeked.text, peeked.truncated) == ((root / "CLAUDE.md").read_text(), False)
    assert session.peek(RunContext(), ".claude/skills/demo/SKILL.md") is not None
    assert session.peek(RunContext(), "notes.txt") is None
    assert session.peek(RunContext(), ".claude/settings.json") is None
    assert session.peek(RunContext(), "../proj/CLAUDE.md") is None


def test_a_peek_is_cut_at_the_character_limit(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "CLAUDE.md").write_text("a" * (PEEK_LIMIT + 5))
    session = _session(tmp_path, "2.1.301", root)
    peeked = session.peek(RunContext(), "CLAUDE.md")
    assert peeked is not None and len(peeked.text) == PEEK_LIMIT and peeked.truncated is True


def test_a_brief_is_given_only_for_a_subagent_the_records_name(tmp_path: Path) -> None:
    session = _session(tmp_path, "2.1.308-harness", _project(tmp_path))
    session.refresh(RunContext().now())
    assert session.brief("abrief0000000001") == "PLACEHOLDER-TEXT-19"
    assert session.brief("nosuchagent") is None
    assert session.brief("../../../etc/passwd") is None


def test_a_file_whose_config_scope_is_no_artifact_scope_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    listing = {"invocable": [{"path": "a/SKILL.md", "file_type": "skills", "precedence": "enterprise", "label": "a"}]}
    monkeypatch.setattr("reporails_cli.core.xray.artifacts.expected_loads", lambda _run, root, plugins: listing)
    with pytest.raises(ValueError, match="enterprise"):
        artifact_files(RunContext(), tmp_path, [])


def test_the_model_is_the_latest_main_reply_that_names_one_and_the_window_shows_past_200k(tmp_path: Path) -> None:
    data = _view(_session(tmp_path, "2.1.310-listing", _project(tmp_path))).to_json()
    # The last main reply names no model, so the one before it stands; the subagent's model is not the session's.
    assert data["model"] == "claude-opus-5[1m]"
    assert data["window"] == {"size": 1_000_000, "basis": "observed"}
    assert as_list(data["not_known"]) == []


def test_a_session_below_200k_has_no_window_and_no_model_when_no_row_names_one(tmp_path: Path) -> None:
    data = _view(_session(tmp_path, "2.1.308", _project(tmp_path))).to_json()
    assert data["window"] is None and data["model"] is None
    assert "context window" in as_list(data["not_known"])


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


def test_a_file_that_entered_two_contexts_is_a_repeated_instruction(tmp_path: Path) -> None:
    view = _view(_session(tmp_path, "2.1.310-listing", _project(tmp_path)))
    claude = next(s for s in view.sources if s.id == "CLAUDE.md")
    assert len(claude.had_by) == 2
    (fact,) = [f for f in view.verdict.facts if f.kind == "repeated_instructions"]
    assert dict(fact.numbers) == {"files": 1, "contexts": 2, "tokens_est": claude.tokens_est}
    assert fact.target is not None and (fact.target.kind, fact.target.value) == ("path", "CLAUDE.md")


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


def test_a_session_written_a_minute_ago_has_its_unanswered_agent_running_and_one_written_an_hour_ago_does_not(
    tmp_path: Path,
) -> None:
    root = _project(tmp_path)
    session = _session(tmp_path, HANDOFFS, root)
    path = tmp_path / HANDOFFS / "session.jsonl"
    _touch(path, 60)
    assert _agents_without_result(_view(session)) == {"running"}
    _touch(path, 3600)
    assert _agents_without_result(_view(session)) == {"no_handback"}


def test_the_handoffs_session_background_acknowledgements_are_no_size_coming_back(tmp_path: Path) -> None:
    view = _handoffs(tmp_path)
    ended = {edge.child[:5]: (edge.outcome, edge.back) for edge in view.edges}
    for child in ("aeee0", "afff0"):
        assert ended[child][0] in {"stopped", "no_handback"} and ended[child][1] is None


def test_the_vocabulary_words_the_triggers_and_the_fact_notes_for_the_page(tmp_path: Path) -> None:
    adapter = _handoffs(tmp_path).to_json()["adapter"]
    assert isinstance(adapter, dict)
    triggers = adapter["triggers"]
    assert isinstance(triggers, list)
    assert [item["key"] for item in triggers if isinstance(item, dict)] == [
        "session_start", "path_match", "agent", "inherited", "hook", "attached",
    ]  # fmt: skip
    assert adapter["fact_notes"] == {
        "memory_unlinked": "{count} not linked",
        "repeated_instructions": "in {contexts} contexts",
        "kind_absent": "No {label} configured",
    }


def test_a_kind_absent_fact_targets_a_source_kind_of_the_adapter_never_an_artifact_kind(tmp_path: Path) -> None:
    view = _handoffs(tmp_path)
    kinds = {item.key for item in view.adapter.source_kinds}
    absent = [fact for fact in view.verdict.facts if fact.kind == "kind_absent"]
    assert absent and all(fact.target is not None and fact.target.value in kinds for fact in absent)


def test_the_size_of_each_listed_agent_definition_is_found_by_its_type(tmp_path: Path) -> None:
    root = _project(tmp_path)
    sizes = agent_file_sizes(artifact_files(RunContext(), root, []), root, RunContext().expand_user)
    assert sizes["helper"] == (root / ".claude" / "agents" / "helper.md").stat().st_size > 0


def test_a_peek_splits_the_frontmatter_block_from_the_body(tmp_path: Path) -> None:
    root = _project(tmp_path)
    (root / "CLAUDE.md").write_text("---\nname: demo\npaths: [a]\n---\n# Body\n\ntext\n")
    session = _session(tmp_path, "2.1.301", root)
    session.refresh(RunContext().now())
    peeked = session.peek(RunContext(), "CLAUDE.md")
    assert peeked is not None
    assert (peeked.frontmatter, peeked.body) == ("name: demo\npaths: [a]", "# Body\n\ntext\n")
    assert peeked.text.startswith("---\n")


def _excluding_sub(tmp_path: Path) -> XraySession:
    root = _project(tmp_path)
    (root / ".ails").mkdir()
    (root / ".ails" / "config.yml").write_text("exclude_dirs:\n  - sub\n")
    session = _session(tmp_path, "2.1.301", root)
    session.refresh(RunContext().now())
    return session


def test_a_peek_serves_a_file_the_session_recorded_as_loaded_though_the_page_lists_none(tmp_path: Path) -> None:
    session = _excluding_sub(tmp_path)
    peeked = session.peek(RunContext(), "sub/CLAUDE.md")
    assert peeked is not None and peeked.text == "# Sub\n\nKeep `sub/` small.\n"


def test_a_peek_refuses_an_unlisted_file_the_session_never_loaded(tmp_path: Path) -> None:
    session = _excluding_sub(tmp_path)
    (session._root / "sub" / "OTHER.md").write_text("other\n")
    assert session.peek(RunContext(), "sub/OTHER.md") is None


def test_a_file_recorded_as_loaded_but_unlisted_is_a_file_to_check_or_fix(tmp_path: Path) -> None:
    session = _excluding_sub(tmp_path)
    assert session.acts_on(RunContext(), "sub/CLAUDE.md") is True
    assert session.acts_on(RunContext(), "sub/OTHER.md") is False


def test_a_recorded_auto_memory_file_the_listing_leaves_out_is_a_memory_file(tmp_path: Path) -> None:
    session = _excluding_sub(tmp_path)
    (session._root / "sub" / "AUTO.md").write_text("note\n")
    session._transcript.append(
        replace(
            session._transcript[0],
            event="instruction_load",
            item=InstructionLoad(str(session._root / "sub" / "AUTO.md"), "AutoMem"),
        )
    )
    item = session._shown_as(RunContext(), "sub/AUTO.md")
    assert item is not None and item.kind == "memory"


def test_a_malformed_remote_settings_cache_opens_the_view_lists_the_files_and_shows_the_refusal(
    tmp_path: Path,
) -> None:
    cache = Path.home() / ".claude" / "remote-settings.json"
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text("{not json")
    view = _view(_session(tmp_path, "2.1.301", _project(tmp_path)))
    assert any(source.path == "CLAUDE.md" for source in view.sources)
    (refusal,) = [r for r in view.gaps.refusals if "remote-settings.json" in r]
    assert "AGENTS.md files and plugins Claude Code loads may differ" in refusal


def test_a_malformed_plugin_record_and_a_malformed_cache_are_both_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = Path.home() / ".claude" / "remote-settings.json"
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text("[]")
    (tmp_path / "plugins").mkdir()
    (tmp_path / "plugins" / "installed_plugins.json").write_text("{not json")
    monkeypatch.setenv("CLAUDE_CODE_PLUGIN_CACHE_DIR", str(tmp_path / "plugins"))
    refusals = _view(_session(tmp_path, "2.1.301", _project(tmp_path))).gaps.refusals
    assert any("installed_plugins.json" in r for r in refusals)
    assert any("remote-settings.json" in r for r in refusals)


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


def test_two_views_with_nothing_changed_walk_the_project_once_and_a_config_edit_walks_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    walks: list[int] = []

    def counting(*args: object, **kwargs: object) -> object:
        walks.append(1)
        return artifact_files(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("reporails_cli.core.xray.session.artifact_files", counting)
    root = _project(tmp_path)
    session = _session(tmp_path, "2.1.301", root)
    first = _view(session)
    second = _view(session)
    assert len(walks) == 1 and second.version == first.version
    (root / ".ails").mkdir()
    (root / ".ails" / "config.yml").write_text("exclude_dirs:\n  - sub\n", encoding="utf-8")
    third = _view(session)
    assert len(walks) == 2 and third.version != second.version
    (root / ".ails" / "config.yml").write_text("exclude_dirs:\n  - sub\n  - other\n", encoding="utf-8")
    _view(session)
    assert len(walks) == 3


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


def test_a_poll_with_nothing_changed_gives_the_view_built_last_without_building_again(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    builds = _count_builds(monkeypatch)
    session = _session(tmp_path, "2.1.301", _project(tmp_path))
    first = _poll(session)
    second = _poll(session)
    third = _poll(session)
    assert len(builds) == 1 and second is first and third is first and first.version == 1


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


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no executable bit")
def test_a_hook_script_made_executable_between_two_polls_shows_on_the_second(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    builds = _count_builds(monkeypatch)
    root = _project(tmp_path)
    script = root / ".claude" / "hooks" / "guard.sh"
    script.parent.mkdir()
    script.write_text("#!/bin/sh\nexit 0\n")
    script.chmod(0o644)
    handler = {"type": "command", "command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/guard.sh'}
    (root / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"Stop": [{"hooks": [handler]}]}}))
    session = _session(tmp_path, "2.1.301", root)

    def reasons(view: XrayView) -> list[str | None]:
        return [s.detail.health.cannot_fire for s in view.sources if isinstance(s.detail, HookDetail)]

    assert reasons(_poll(session)) == ["not_executable"]
    assert reasons(_poll(session)) == ["not_executable"] and len(builds) == 1
    script.chmod(0o755)
    assert reasons(_poll(session)) == [None] and len(builds) == 2


def test_a_session_that_stops_being_live_by_the_clock_alone_is_built_again(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    builds = _count_builds(monkeypatch)
    session = _session(tmp_path, "2.1.301", _project(tmp_path))
    now = time.time()
    written = tmp_path / "2.1.301" / "session.jsonl"
    os.utime(written, (now, now))
    clock = SimpleNamespace(time=lambda: now + 10)
    monkeypatch.setattr(RunContext, "epoch_seconds", lambda _self: clock.time())
    _poll(session)
    _poll(session)
    assert len(builds) == 1
    clock.time = lambda: now + LIVE_WINDOW_S + 60
    _poll(session)
    assert len(builds) == 2


def test_a_session_read_in_the_background_after_a_view_gives_the_next_view_built_again(
    tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    builds = _count_builds(monkeypatch)
    jobs: list[Callable[[], None]] = []
    monkeypatch.setattr(xray_session, "_in_background", jobs.append)
    root = _project(tmp_path)
    session = _session(tmp_path, "2.1.301", root)
    _earlier_session(root, "previous", _hook_row("PreToolUse:Read", "true", "h1"))
    _poll(session)
    _poll(session)
    assert len(jobs) == 1 and len(builds) == 1
    jobs[0]()
    after = _poll(session)
    assert len(builds) == 2 and after.version == 2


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


def test_a_relative_search_path_labels_the_call_as_it_was_written(tmp_path: Path, home: Path) -> None:
    root = _project(tmp_path)
    session = _session(tmp_path, HANDOFFS, root)
    transcript = tmp_path / HANDOFFS / "session.jsonl"
    lines = transcript.read_text(encoding="utf-8").splitlines()
    calls = (
        ("toolu_g1", "Grep", {"pattern": "TODO", "path": "./src/"}),
        ("toolu_g2", "Glob", {"pattern": "**/*.md", "path": "docs/"}),
    )
    lines[15:15] = [json.dumps(row) for row in _path_call_rows(calls)]
    transcript.write_text("\n".join(lines) + "\n", encoding="utf-8")
    labels = _labels_with(_view(session).to_json(), ("Grep", "Glob"))
    assert "Grep · ./src/" in labels
    assert "Glob · docs/" in labels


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
