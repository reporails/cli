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
    EventKind,
    EventRecord,
    HarnessEntry,
    HarnessKind,
    InstructionLoad,
    ReplyText,
    SubagentMeta,
    TokenUsage,
    ToolCategory,
    ToolUse,
)
from reporails_cli.core.platform.dto.xray import (
    AdapterVocabulary,
    Graph,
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
from reporails_cli.core.xray.graph.build import build_graph
from reporails_cli.core.xray.graph.port import PRODUCERS, register
from reporails_cli.core.xray.graph.sources import build_sources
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


def _hook(label: str, chars: int, event: str) -> HarnessEntry:
    return HarnessEntry("hook_note", label, None, chars, event=event)


def _typed_launch(seconds: float, sub: str, parent: str | None, use_id: str, agent_type: str) -> EventRecord:
    return replace(launch(seconds, sub, parent, use_id), subagent_type=agent_type)


def _definition(root: Path, label: str) -> ArtifactFile:
    path = root / ".claude" / "agents" / f"{label}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x" * 80)
    return ArtifactFile(str(path), "agent", "project", None, label, None, None)


def _hook_note(seconds: float, label: str, event: str, chars: int) -> EventRecord:
    return rec("harness", seconds, item=HarnessEntry("hook_note", label, None, chars, event=event))


def _launches(tmp_path: Path, times: list[float], span: float) -> list[tuple[str, ...]]:
    records: list[EventRecord] = [reply(0)]
    for number, seconds in enumerate(times):
        sub, use_id = f"S{number}", f"tu{number}"
        records += [call(seconds, use_id, "agent"), launch(seconds + 0.1, sub, None, use_id), reply(seconds + 1, sub)]
    records.append(reply(span))
    graph = _graph(tmp_path, records)
    return [burst.members for burst in _node(graph, "main").tree.bursts]


def _handoff_edge(
    child: str, out_t: float, back_t: float | None, down: int = 10, outcome: AgentOutcome | None = "returned"
) -> XrayEdge:
    return XrayEdge("p", child, down, None, out_t, back_t, outcome)


def _entry(kind: HarnessKind, label: str, count: int | None, chars: int, seconds: float = 0.5) -> EventRecord:
    return rec("harness", seconds, item=HarnessEntry(kind, label, count, chars))


def _own_items(graph: Graph, node: str = "main") -> list[XrayOwnItem]:
    """The items of an agent's own context in display order."""
    shown = _agent(_node(graph, node)).in_context
    assert shown is not None
    return list(shown.own.rows)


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


def _priced(seconds: float, sub: str | None = None, model: str = "claude-opus-4-8") -> EventRecord:
    """A reply of `model` that cost 0.0075 USD at list price when the model is priced."""
    usage = TokenUsage(f"m-{sub}-{seconds}", 1000, 0, 0, model=model, output_tokens=100)
    return rec("assistant_usage", seconds, sub, usage=usage)
