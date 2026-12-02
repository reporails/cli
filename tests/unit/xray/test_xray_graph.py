"""The node graph: the tree of agents, what each was handed and handed back, how each ended, and the facts every
node with a spine carries, built from records shaped as the transcript adapter emits them."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonValue
from reporails_cli.core.platform.dto.events import (
    CompactionBoundary,
    EventKind,
    EventRecord,
    HarnessEntry,
    HarnessKind,
    HookFiring,
    InstructionLoad,
    ReplyText,
    SkillRun,
    SubagentMeta,
    TokenUsage,
    ToolCategory,
    ToolUse,
)
from reporails_cli.core.platform.dto.xray import (
    AdapterVocabulary,
    Graph,
    XrayBurstSettings,
)
from reporails_cli.core.platform.dto.xray_build import (
    Frame,
    NodeProducer,
    Produced,
    ProducedNode,
    ProducedSpine,
    ProducerContext,
    SourceTable,
    WorkflowReading,
)
from reporails_cli.core.platform.dto.xray_composition import XrayComposition
from reporails_cli.core.platform.dto.xray_graph import (
    AgentOutcome,
    LoadEvent,
    NodeKind,
    XrayAgentDetail,
    XrayBack,
    XrayDown,
    XrayEdge,
    XrayNode,
    XrayUsage,
)
from reporails_cli.core.platform.dto.xray_own import XrayOwnItem
from reporails_cli.core.platform.dto.xray_sources import ArtifactFile, ArtifactKind, FindingTally
from reporails_cli.core.xray.artifacts import build_artifacts
from reporails_cli.core.xray.cost import agent_cost, load_price_list
from reporails_cli.core.xray.derive import epoch
from reporails_cli.core.xray.funnel import build_funnel
from reporails_cli.core.xray.graph.agents import MAIN_ID
from reporails_cli.core.xray.graph.build import build_graph
from reporails_cli.core.xray.graph.bursts import bursts
from reporails_cli.core.xray.graph.port import PRODUCERS, register
from reporails_cli.core.xray.graph.sources import build_sources, ran_sources
from reporails_cli.core.xray.vocabulary import vocabulary_for

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]

BASE = datetime(2026, 10, 31, 10, 0, 0, tzinfo=UTC)


def at(seconds: float) -> str:
    """The written time `seconds` after the session's first record."""
    return (BASE + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def rec(event: EventKind, seconds: float, sub: str | None = None, **fields: object) -> EventRecord:
    """A record of the session at `seconds`, of the main agent or of subagent `sub`."""
    return EventRecord(agent="claude", event=event, session_id="s", time=at(seconds), subagent_id=sub, **fields)  # type: ignore[arg-type]


def reply(seconds: float, sub: str | None = None, context: int = 1000) -> EventRecord:
    """A reply whose context is `context` tokens."""
    return rec("assistant_usage", seconds, sub, usage=TokenUsage(f"msg-{sub}-{seconds}", 1, 0, context - 1))


def launch(
    seconds: float,
    sub: str,
    parent: str | None,
    use_id: str,
    *,
    description: str | None = "task",
    brief_chars: int | None = 0,
    stopped: bool = False,
    background: bool = False,
) -> EventRecord:
    """The run record of subagent `sub`, launched by the call `use_id` of `parent`."""
    meta = SubagentMeta(description, parent, use_id, None, brief_chars, stopped, background)
    return rec("subagent_run", seconds, sub, subagent_type="general-purpose", item=meta)


def call(
    seconds: float,
    use_id: str,
    category: ToolCategory,
    sub: str | None = None,
    *,
    name: str = "Tool",
    path: str | None = None,
    server: str | None = None,
    chars: int | None = None,
    fingerprint: str | None = None,
) -> EventRecord:
    """A tool call."""
    return rec("tool_call", seconds, sub, tool=ToolUse(name, use_id, path, server, category, chars, fingerprint))


def result(
    seconds: float, use_id: str, sub: str | None = None, chars: int = 0, error: bool = False, *, ack: bool = False
) -> EventRecord:
    """The result of the call `use_id`; `ack` marks one that only acknowledges a background launch."""
    return rec("tool_result", seconds, sub, tool=ToolUse(use_id=use_id, chars=chars, error=error, launch_ack=ack))


def load(
    seconds: float, file: ArtifactFile | Path, sub: str | None = None, memory_type: str = "Project"
) -> EventRecord:
    """An instruction file loaded."""
    path = file if isinstance(file, Path) else Path(file.path)
    return rec("instruction_load", seconds, sub, item=InstructionLoad(str(path), memory_type))


def harness(seconds: float, kind: HarnessKind, label: str, chars: int, sub: str | None = None) -> EventRecord:
    """A piece of the harness's context."""
    return rec("harness", seconds, sub, item=HarnessEntry(kind, label, None, chars))


def _file(root: Path, name: str, size: int, kind: ArtifactKind = "instructions") -> ArtifactFile:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x" * size)
    return ArtifactFile(str(path), kind, "project", None, name, None, None)


def _graph(
    root: Path,
    records: Sequence[EventRecord],
    files: Sequence[ArtifactFile] = (),
    *,
    advertised: dict[str, bool | None] | None = None,
    findings: dict[str, FindingTally] | None = None,
    runnable: dict[str, str] | None = None,
    vocabulary: AdapterVocabulary | None = None,
    agent_files: dict[str, int] | None = None,
    live: bool = False,
) -> Graph:
    frame = Frame(
        epoch(at(0)) or 0.0,
        RunContext().home().anchors(root),
        findings or {},
        runnable or {},
        agent_files or {},
        live,
        RunContext().expand_user,
    )
    artifacts = build_artifacts(RunContext(), files, findings or {}, root, advertised=advertised or {})
    vocab = vocabulary or vocabulary_for("claude", [])
    return build_graph(
        list(records),
        frame,
        build_sources(RunContext(), artifacts, records, frame),
        vocab,
        load_price_list(),
        workflows=WorkflowReading(()),
    )


def _node(graph: Graph, node_id: str) -> XrayNode:
    return next(node for node in graph.nodes if node.id == node_id)


def _edge(graph: Graph, child: str) -> XrayEdge:
    return next(edge for edge in graph.edges if edge.child == child)


def _agent(node: XrayNode) -> XrayAgentDetail:
    assert isinstance(node.detail, XrayAgentDetail)
    return node.detail


def _tree_records() -> list[EventRecord]:
    """D is launched by main last but its records come first; A launches B, B launches C; D names a parent that is
    no subagent."""
    return [
        launch(20, "D", "ghost", "tuD"),
        reply(21, "D"),
        reply(1),
        call(5, "tuA", "agent"),
        launch(6, "A", None, "tuA"),
        reply(7, "A"),
        call(8, "tuB", "agent", "A"),
        launch(9, "B", "A", "tuB"),
        reply(10, "B"),
        call(11, "tuC", "agent", "B"),
        launch(12, "C", "B", "tuC"),
        reply(13, "C"),
        call(19, "tuD", "agent"),
        reply(30),
    ]


def _text(seconds: float, sub: str, chars: int, *, synthetic: bool = False) -> EventRecord:
    """The text an assistant row of `sub` carries."""
    return rec("assistant_text", seconds, sub, item=ReplyText(chars, synthetic))


@pytest.mark.parametrize(
    ("meta", "tail", "end", "expected", "back", "back_t"),
    [
        # A final text reply is what the subagent returns to its parent.
        ({}, [_text(250, "X", 90)], 250, "returned", 22, 250.0),
        # The reply counts as the last one, not the first text.
        ({}, [_text(200, "X", 400), _text(250, "X", 90)], 250, "returned", 22, 250.0),
        # A last assistant row that is a tool call is no reply.
        ({}, [_text(200, "X", 400), call(250, "t1", "other", "X")], 250, "no_handback", None, None),
        # Text before a call in the same moment still ends on the call.
        ({}, [_text(250, "X", 400), call(250, "t1", "other", "X")], 250, "no_handback", None, None),
        ({"stopped": True}, [_text(250, "X", 90)], 250, "stopped", None, None),
        # Still within the running window of the session's last record.
        ({}, [_text(950, "X", 90)], 950, "running", None, None),
        # A background launch's acknowledgement is not what came back; the reply is.
        ({"background": True}, [result(6, "tuX", chars=10), _text(250, "X", 90)], 250, "returned", 22, 250.0),
        # A foreground result is what the parent got, whatever the subagent's last text was.
        ({}, [result(260, "tuX", chars=80), _text(250, "X", 400)], 250, "returned", 20, 260.0),
    ],
)
def test_a_subagent_that_ends_on_a_text_reply_returns_it_and_one_that_ends_on_a_call_does_not(
    tmp_path: Path,
    meta: dict[str, bool],
    tail: list[EventRecord],
    end: float,
    expected: str,
    back: int | None,
    back_t: float | None,
) -> None:
    records = [
        reply(1),
        call(5, "tuX", "agent"),
        launch(6, "X", None, "tuX", stopped=meta.get("stopped", False), background=meta.get("background", False)),
        reply(7, "X"),
        reply(end, "X"),
        reply(1000),
        *tail,
    ]
    edge = _edge(_graph(tmp_path, records, live=end > 900), "X")
    assert (edge.outcome, edge.back, edge.back_t) == (expected, back, back_t)


def _runs(tmp_path: Path, shape: list[tuple[str, bool]]) -> list[tuple[int, str]]:
    """Shell calls in order, each (fingerprint, failed), a read call between each pair."""
    records: list[EventRecord] = [reply(0)]
    seconds = 10.0
    for number, (fingerprint, failed) in enumerate(shape):
        use_id = f"b{number}"
        records += [
            call(seconds, use_id, "run", name="Bash", fingerprint=fingerprint),
            result(seconds + 1, use_id, error=failed),
            call(seconds + 2, f"r{number}", "read", name="Read"),
        ]
        seconds += 10
    track = next(item for item in _graph(tmp_path, records).tracks if item.node == "main")
    return [(run.count, run.call_id) for run in track.failure_runs]


def test_the_findings_of_a_nodes_sources_add_up_in_its_slot(tmp_path: Path) -> None:
    one, two = _file(tmp_path, "CLAUDE.md", 40), _file(tmp_path, "sub/CLAUDE.md", 40)
    tallies = {
        "CLAUDE.md": FindingTally(3, {"error": 1, "warning": 2, "info": 0}),
        "sub/CLAUDE.md": FindingTally(2, {"error": 0, "warning": 2, "info": 0}),
    }
    graph = _graph(tmp_path, [load(0.1, one), load(0.2, two), reply(1)], [one, two], findings=tallies)
    assert _node(graph, "main").slots["instructions"].findings == 5


def test_a_loaded_file_the_listing_lacks_still_shows_as_a_source(tmp_path: Path) -> None:
    stray = tmp_path / "other" / "CLAUDE.md"
    stray.parent.mkdir()
    stray.write_text("y" * 80)
    graph = _graph(tmp_path, [load(0.1, stray), reply(1)])
    (source,) = graph.sources
    assert (source.id, source.kind, source.tokens_est, source.had_by, source.actionable) == (
        "other/CLAUDE.md",
        "instructions",
        20,
        ("main",),
        True,
    )


_NO_COST = agent_cost([], load_price_list().models, 0.0, (), SourceTable((), Path(), RunContext().expand_user, {}, {}))


class _Widget:
    """A producer of a second node kind whose node hangs under an agent."""

    kind = cast(NodeKind, "widget")

    def __init__(self, parent: str, source: str | None = None) -> None:
        self.parent = parent
        self.source = source
        self.producer = NodeProducer(self.kind, self.produce)

    def produce(self, records: Sequence[EventRecord], frame: Frame, context: ProducerContext) -> Produced:
        detail = XrayAgentDetail(
            None,
            None,
            (),
            XrayDown(None, 0),
            XrayBack(None, None, None),
            None,
            (),
            (),
            False,
            XrayUsage(_NO_COST, XrayComposition((), None)),
            None,
        )
        loads = () if self.source is None else (LoadEvent(self.source, 1.0, None, "agent", None, None),)
        spine = ProducedSpine((), loads, (), (), (1.0,), ())
        node = ProducedNode("w1", self.kind, self.parent, "a widget", None, 1.0, 2.0, detail, spine)
        return Produced((node,), (XrayEdge(self.parent, "w1", 0, None, 1.0, None, None),))


@pytest.fixture(name="widget")
def _widget() -> Iterator[_Widget]:
    stub = _Widget("A")
    register(stub.producer)
    yield stub
    PRODUCERS.remove(stub.producer)


def test_a_producer_of_a_kind_already_registered_is_refused(widget: _Widget) -> None:
    with pytest.raises(ValueError, match="widget"):
        register(_Widget("A").producer)
    assert widget.producer in PRODUCERS


def _shape(value: JsonValue) -> JsonValue:
    """The keys a JSON value holds, recursively; a list holds the merge of its elements' keys."""
    if isinstance(value, dict):
        return {key: _shape(item) for key, item in value.items()}
    if isinstance(value, list):
        merged: dict[str, JsonValue] = {}
        for item in value:
            shape = _shape(item)
            if isinstance(shape, dict):
                merged = {**shape, **{key: inner for key, inner in merged.items() if inner is not None}}
        return merged or None
    return None


def _differences(built: JsonValue, sample: JsonValue, path: str) -> list[str]:
    """Where the key structure of `built` and `sample` differ; a null on either side holds no structure to compare,
    and neither does a map keyed by source id."""
    if not isinstance(built, dict) or not isinstance(sample, dict) or path.endswith(".child_sources"):
        return []
    found = [f"{path}.{key}" for key in sorted(built.keys() ^ sample.keys())]
    for key in built.keys() & sample.keys():
        found += _differences(built[key], sample[key], f"{path}.{key}")
    return found


def test_a_skill_that_ran_is_used_a_forked_one_is_used_but_not_loaded_and_a_command_counts_as_a_skill(
    tmp_path: Path,
) -> None:
    plain = _file(tmp_path, ".claude/skills/plain/SKILL.md", 80, "skill")
    forked = _file(tmp_path, ".claude/skills/forked/SKILL.md", 80, "skill")
    command = _file(tmp_path, ".claude/commands/go.md", 80, "command")
    idle = _file(tmp_path, ".claude/skills/idle/SKILL.md", 80, "skill")
    records = [
        reply(1),
        rec("skill_run", 2, item=SkillRun("plain", False)),
        rec("skill_run", 3, item=SkillRun("forked", True)),
        rec("skill_run", 4, item=SkillRun("go", False)),
    ]
    runnable = {"plain": plain.path, "forked": forked.path, "go": command.path, "idle": idle.path}
    frame = Frame(
        epoch(at(0)) or 0.0, RunContext().home().anchors(tmp_path), {}, runnable, {}, False, RunContext().expand_user
    )
    files = [plain, forked, command, idle]
    table = build_sources(
        RunContext(), build_artifacts(RunContext(), files, {}, tmp_path, advertised={}), records, frame
    )
    graph = build_graph(
        records, frame, table, vocabulary_for("claude", []), load_price_list(), workflows=WorkflowReading(())
    )
    (row,) = build_funnel(table, graph.sources, ["skill"], ran_sources(records, table.by_run))
    assert (row.kind, row.on_disk, row.loaded, row.used) == ("skill", 4, 2, 3)


def _hook(label: str, chars: int, event: str) -> HarnessEntry:
    return HarnessEntry("hook_note", label, None, chars, event=event)


def _typed_launch(seconds: float, sub: str, parent: str | None, use_id: str, agent_type: str) -> EventRecord:
    return replace(launch(seconds, sub, parent, use_id), subagent_type=agent_type)


def _definition(root: Path, label: str) -> ArtifactFile:
    path = root / ".claude" / "agents" / f"{label}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x" * 80)
    return ArtifactFile(str(path), "agent", "project", None, label, None, None)


def test_a_definition_nobody_listed_or_launched_is_on_disk(tmp_path: Path) -> None:
    graph = _graph(tmp_path, [reply(1), reply(30)], [_definition(tmp_path, "idle")])
    (source,) = [item for item in graph.sources if item.kind == "agent"]
    assert (source.availability, source.launches) == ("on_disk", 0)


def _hook_note(seconds: float, label: str, event: str, chars: int) -> EventRecord:
    return rec("harness", seconds, item=HarnessEntry("hook_note", label, None, chars, event=event))


def test_close_loads_of_one_hook_are_one_stretch_and_a_lone_note_stays_a_load(tmp_path: Path) -> None:
    records = [
        reply(0),
        _hook_note(0.5, "SessionStart:startup", "SessionStart", 120),
        _hook_note(100, "PreToolUse:Edit", "PreToolUse", 400),
        _hook_note(110, "PreToolUse:Edit", "PreToolUse", 800),
        _hook_note(120, "PreToolUse:Edit", "PreToolUse", 400),
        reply(1000),
    ]
    graph = _graph(tmp_path, records)
    station = next(item for item in graph.stations if item.node == "main")
    assert [(h.source, h.first, h.last, h.count, h.tokens_est) for h in station.hooks] == [
        ("hook:PreToolUse:Edit", 100.0, 120.0, 3, 400)
    ]
    assert [load.source for load in station.loads] == ["hook:SessionStart:startup"]
    # The hook still counts as a source the node had.
    assert next(item for item in graph.sources if item.id == "hook:PreToolUse:Edit").had_by == ("main",)


def _launches(tmp_path: Path, times: list[float], span: float) -> list[tuple[str, ...]]:
    records: list[EventRecord] = [reply(0)]
    for number, seconds in enumerate(times):
        sub, use_id = f"S{number}", f"tu{number}"
        records += [call(seconds, use_id, "agent"), launch(seconds + 0.1, sub, None, use_id), reply(seconds + 1, sub)]
    records.append(reply(span))
    graph = _graph(tmp_path, records)
    return [burst.members for burst in _node(graph, "main").tree.bursts]


def test_four_launches_within_a_minute_of_a_ten_minute_agent_are_one_burst(tmp_path: Path) -> None:
    assert _launches(tmp_path, [100, 120, 140, 160], 600) == [("S0", "S1", "S2", "S3")]


def _handoff_edge(
    child: str, out_t: float, back_t: float | None, down: int = 10, outcome: AgentOutcome | None = "returned"
) -> XrayEdge:
    return XrayEdge("p", child, down, None, out_t, back_t, outcome)


def test_the_window_grows_with_a_long_agent_and_a_burst_sums_what_went_down() -> None:
    settings = XrayBurstSettings(window_s=90.0, window_share=0.013, min_size=3)
    edges = [_handoff_edge("a", 0, 50), _handoff_edge("b", 93, 80), _handoff_edge("c", 93.5, 120)]
    assert bursts(edges, 600.0, settings, {}, ()) == ()
    (found,) = bursts(edges, 7200.0, settings, {}, ())
    assert (found.members, found.first_launch, found.last_return, found.down_tokens) == (("a", "b", "c"), 0, 120, 30)
    (open_run,) = bursts(
        [_handoff_edge("a", 0, 5), _handoff_edge("b", 1, None, outcome="running"), _handoff_edge("c", 2, 7)],
        600.0,
        settings,
        {"a": 5, "b": 9, "c": 7},
        (),
    )
    assert open_run.last_return is None


def test_a_member_that_did_not_hand_back_ends_the_burst_at_its_own_end() -> None:
    settings = XrayBurstSettings(window_s=90.0, window_share=0.013, min_size=3)
    edges = [
        _handoff_edge("a", 0, 5),
        _handoff_edge("b", 1, None, outcome="stopped"),
        _handoff_edge("c", 2, None, outcome="no_handback"),
    ]
    (found,) = bursts(edges, 600.0, settings, {"a": 5, "b": 40, "c": 30}, ())
    assert found.last_return == 40


def _entry(kind: HarnessKind, label: str, count: int | None, chars: int, seconds: float = 0.5) -> EventRecord:
    return rec("harness", seconds, item=HarnessEntry(kind, label, count, chars))


def _own_items(graph: Graph, node: str = "main") -> list[XrayOwnItem]:
    """The items of an agent's own context in display order."""
    shown = _agent(_node(graph, node)).in_context
    assert shown is not None
    return list(shown.own.rows)


def test_a_memory_item_is_labelled_without_its_type_prefix_and_the_index_is_told_apart(tmp_path: Path) -> None:
    topic = tmp_path / "feedback_pnpm-only.md"
    index = tmp_path / "MEMORY.md"
    topic.write_text("x")
    index.write_text("x")
    files = [
        ArtifactFile(str(topic), "memory", "auto", None, "pnpm-only", "feedback", True),
        ArtifactFile(str(index), "memory", "auto", None, "MEMORY.md", None, None),
    ]
    memory = [source for source in _graph(tmp_path, [reply(1)], files).sources if source.kind == "memory"]
    assert [(source.label, source.memory_role) for source in memory] == [("pnpm-only", "item"), ("MEMORY.md", "index")]


def test_a_rules_scopes_come_from_its_frontmatter(tmp_path: Path) -> None:
    scoped = tmp_path / ".claude" / "rules" / "py.md"
    scoped.parent.mkdir(parents=True)
    scoped.write_text('---\npaths:\n  - "src/**/*.py"\n  - tests/*.py\n---\n# Python\n')
    plain = tmp_path / ".claude" / "rules" / "all.md"
    plain.write_text("# Everything\n")
    files = [
        ArtifactFile(str(scoped), "rule", "project", None, "py", None, None),
        ArtifactFile(str(plain), "rule", "project", None, "all", None, None),
    ]
    rules = {source.label: source for source in _graph(tmp_path, [reply(1)], files).sources if source.kind == "rule"}
    assert rules["py.md"].scopes == ("src/**/*.py", "tests/*.py")
    assert rules["all.md"].scopes == ()


def test_an_mcp_server_lists_its_tools_with_their_call_counts(tmp_path: Path) -> None:
    records = [
        reply(1),
        call(2, "t1", "mcp", name="mcp__docs__search", server="docs"),
        call(3, "t2", "mcp", name="mcp__docs__fetch", server="docs"),
        call(4, "t3", "mcp", name="mcp__docs__search", server="docs"),
        call(5, "t4", "mcp", name="mcp__other__ping", server="other"),
        reply(30),
    ]
    servers = {source.name: source for source in _graph(tmp_path, records).sources if source.kind == "mcp"}
    assert servers["docs"].tools == (("mcp__docs__search", 2), ("mcp__docs__fetch", 1))
    assert servers["other"].tools == (("mcp__other__ping", 1),)


def _context_session(root: Path) -> tuple[list[EventRecord], list[ArtifactFile]]:
    claude = _file(root, "CLAUDE.md", 400)
    rule = _file(root, ".claude/rules/py.md", 800, "rule")
    records = [
        _entry("skill_list", "skills", 5, 4000),
        _entry("agent_list", "agents", 3, 400),
        load(0.4, claude),
        reply(1, context=30_000),
        load(2, rule, memory_type="nested"),
        _hook_note(3, "PreToolUse:hook", "PreToolUse", 200),
        _hook_note(4, "PreToolUse:hook", "PreToolUse", 200),
        call(5, "tuA", "agent"),
        _typed_launch(6, "A", None, "tuA", "Explore"),
        load(6.1, claude, "A"),
        reply(7, "A", context=9000),
        reply(40, context=60_000),
    ]
    return records, [claude, rule]


def test_in_context_adds_up_to_the_peak_on_every_node_and_orders_the_rows(tmp_path: Path) -> None:
    records, files = _context_session(tmp_path)
    graph = _graph(tmp_path, records, files)
    for node in graph.nodes:
        shown = _agent(node).in_context
        assert shown is not None and not shown.over
        assert shown.total == _agent(node).peak
        assert sum(row.tokens_est for row in shown.rows) + shown.own.tokens_est == shown.total
    main = _agent(_node(graph, "main")).in_context
    assert main is not None
    assert [(row.key, row.label) for row in main.rows if row.key != "source"] == [
        ("hooks", "PreToolUse:hook"),
        ("rest", "Conversation and tool results"),
    ]
    assert main.own.label == "Claude Code's own context"
    sources = [(row.label, row.kind, row.reason) for row in main.rows if row.key == "source"]
    assert sources == [
        ("CLAUDE.md", "instructions", "loaded with the session's instructions"),
        ("py.md", "rule", "loaded when a matching file was touched"),
    ]
    hook = next(row for row in main.rows if row.key == "hooks")
    assert (hook.reason, hook.tokens_est) == ("fired 2 times", 100)
    sub = _agent(_node(graph, "A")).in_context
    assert sub is not None
    assert [row.key for row in sub.rows] == ["task", "source", "rest"] and sub.own.rows
    assert sum(row.tokens_est for row in sub.rows) + sub.own.tokens_est == sub.total
    assert sub.rows[1].reason == "handed down at launch"


def test_in_context_marks_an_overshoot_and_leaves_the_last_row_at_zero(tmp_path: Path) -> None:
    claude = _file(tmp_path, "CLAUDE.md", 40_000)
    graph = _graph(tmp_path, [load(0.4, claude), reply(1, context=500)], [claude])
    shown = _agent(_node(graph, "main")).in_context
    assert shown is not None and shown.over and shown.total == 500
    assert shown.rows[-1].key == "rest" and shown.rows[-1].tokens_est == 0


def test_the_vocabulary_words_what_used_means_for_each_source_kind_and_the_price_list_states_its_method() -> None:
    kinds = {item.key: (item.verb, item.graph_label) for item in vocabulary_for("claude", []).source_kinds}
    assert kinds["agent"] == ("launched", "subagents") and kinds["mcp"] == ("connected", "MCP servers")
    assert {verb for verb, _ in kinds.values()} == {"loaded", "launched", "read", "connected", "fired"}
    assert "reply" in load_price_list().info.source_method


def test_the_vocabulary_flags_which_kinds_count_as_instructions_in_context_and_which_stay_on_the_spine() -> None:
    kinds = vocabulary_for("claude", []).source_kinds
    assert {item.key for item in kinds if item.instructions} == {"instructions", "rule"}
    assert {item.key for item in kinds if item.spine} == {"hook"}
    flagged = {
        item["key"]: (item["instructions"], item["spine"])
        for item in vocabulary_for("claude", []).to_json()["source_kinds"]
    }  # type: ignore[index, union-attr]
    assert flagged["hook"] == (False, True) and flagged["rule"] == (True, False)


def _priced(seconds: float, sub: str | None = None, model: str = "claude-opus-4-8") -> EventRecord:
    """A reply of `model` that cost 0.0075 USD at list price when the model is priced."""
    usage = TokenUsage(f"m-{sub}-{seconds}", 1000, 0, 0, model=model, output_tokens=100)
    return rec("assistant_usage", seconds, sub, usage=usage)


def test_the_system_prompt_size_leaves_out_the_mcp_instructions_and_hook_notes_the_context_counts_elsewhere(
    tmp_path: Path,
) -> None:
    mcp = HarnessEntry("mcp_instructions", "MCP server instructions", 1, 800, added=(("docs", 800),))
    records = [
        _entry("deferred_tools", "deferred tools", 3, 400),
        rec("harness", 0.3, item=mcp),
        rec("harness", 0.4, item=HarnessEntry("hook_note", "SessionStart:startup", None, 120, event="SessionStart")),
        reply(1, context=1000),
    ]
    sizes = {item.key: item.tokens_est for item in _own_items(_graph(tmp_path, records))}
    # The total less the hook note (30, counted as a hook note), the tool definitions (100) and the MCP servers'
    # instructions (200, once).
    assert sizes["built_in_rest"] == 1000 - 30 - 100 - 200


def test_a_hook_row_counts_only_the_firings_whose_tokens_the_context_still_holds(tmp_path: Path) -> None:
    firing = "UserPromptSubmit:hook"
    records = [reply(0)]
    records += [rec("harness", 1 + n, item=_hook(firing, 400, "UserPromptSubmit")) for n in range(3)]
    records += [
        reply(4),
        rec("post_compact", 5),
        rec("harness", 6, item=_hook(firing, 400, "UserPromptSubmit")),
    ]
    records += [reply(7, context=5000)]
    shown = _agent(_node(_graph(tmp_path, records), "main")).in_context
    assert shown is not None
    hook = next(row for row in shown.rows if row.key == "hooks")
    assert (hook.reason, hook.tokens_est) == ("fired once", 100)


def test_a_session_with_no_instruction_load_records_reads_instruction_files_as_unrecorded_not_as_zero(
    tmp_path: Path,
) -> None:
    claude = _file(tmp_path, "CLAUDE.md", 400)
    records = [_priced(1)]
    graph = _graph(tmp_path, records, [claude])
    (source,) = [item for item in graph.sources if item.kind == "instructions"]
    assert source.availability == "unrecorded"
    main = _agent(_node(graph, "main"))
    assert main.usage.cost.instructions_usd_est is None
    session = _graph(tmp_path, [load(0.1, claude), _priced(1)], [claude])
    assert [item.availability for item in session.sources if item.kind == "instructions"] == ["loaded"]
    assert _agent(_node(session, "main")).usage.cost.instructions_usd_est is not None


def test_the_funnel_does_not_count_an_unrecorded_kind_as_zero_loaded(tmp_path: Path) -> None:
    claude = _file(tmp_path, "CLAUDE.md", 400)
    records = [_priced(1)]
    frame = Frame(
        epoch(at(0)) or 0.0, RunContext().home().anchors(tmp_path), {}, {}, {}, False, RunContext().expand_user
    )
    table = build_sources(
        RunContext(), build_artifacts(RunContext(), [claude], {}, tmp_path, advertised={}), records, frame
    )
    graph = build_graph(
        records, frame, table, vocabulary_for("claude", []), load_price_list(), workflows=WorkflowReading(())
    )
    (row,) = build_funnel(table, graph.sources, ["instructions"], set())
    assert (row.on_disk, row.loaded, row.used) == (1, None, None)


def test_the_funnel_takes_the_unrecorded_kinds_from_the_source_table(tmp_path: Path) -> None:
    claude = _file(tmp_path, "CLAUDE.md", 400)
    records = [load(0.1, claude), _priced(1)]
    frame = Frame(
        epoch(at(0)) or 0.0, RunContext().home().anchors(tmp_path), {}, {}, {}, False, RunContext().expand_user
    )
    table = build_sources(
        RunContext(), build_artifacts(RunContext(), [claude], {}, tmp_path, advertised={}), records, frame
    )
    graph = build_graph(
        records, frame, table, vocabulary_for("claude", []), load_price_list(), workflows=WorkflowReading(())
    )
    (row,) = build_funnel(table, graph.sources, ["instructions"], set())
    assert row.loaded == 1
    (row,) = build_funnel(
        replace(table, unrecorded=frozenset({"instructions"})), graph.sources, ["instructions"], set()
    )
    assert (row.on_disk, row.loaded, row.used) == (1, None, None)


def test_the_files_a_session_start_hook_group_loads_after_a_compaction_count_as_loaded_again(tmp_path: Path) -> None:
    """A compaction at 100 s; its SessionStart hook fires just before, the root file loads before the agent's first
    reply and the two nested files after it, each within seconds of the load before: the hook's group, as the card
    shows it. The stripe names every file of the group as loaded again and only the file with no load as not."""
    root = _file(tmp_path, "CLAUDE.md", 400)
    nested = [_file(tmp_path, f"{name}/CLAUDE.md", 400) for name in ("a", "b")]
    left = _file(tmp_path, "c/CLAUDE.md", 400)
    firing = HookFiring("SessionStart", "SessionStart", "hook-1", "echo", 0, 5, "context_added", 120)
    records = [
        load(1, root),
        *(load(2, file, memory_type="nested") for file in [*nested, left]),
        reply(3),
        rec("hook_firing", 99.6, item=firing),
        rec("post_compact", 100, source="manual", item=CompactionBoundary("b")),
        load(104, root),
        reply(110),
        load(120, nested[0], memory_type="nested"),
        load(141, nested[1], memory_type="nested"),
        reply(150),
    ]
    graph = _graph(tmp_path, records, [root, *nested, left])
    (station,) = (item for item in graph.stations if item.node == MAIN_ID)
    (group,) = station.groups
    assert group.hook == "hook:SessionStart"
    (compaction,) = station.compactions
    states = {Path(item.source).parent.name: item.state for item in compaction.files}
    assert states == {"": "reloaded", "a": "reloaded", "b": "reloaded", "c": "summarized"}
