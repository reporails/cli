"""The agent producer: the main agent and every subagent as nodes, with what each was handed, what it handed back and
how it ended."""

from __future__ import annotations

from collections.abc import Sequence

from reporails_cli.core.platform.dto.attachments import WHOLE_FILE_ATTACHMENT_KINDS, FileAttachment
from reporails_cli.core.platform.dto.events import ASSISTANT_ROW_KINDS, EventRecord, SubagentMeta, is_note_kind
from reporails_cli.core.platform.dto.workflows import WorkflowStatus
from reporails_cli.core.platform.dto.xray_build import (
    AgentRecords,
    AgentReply,
    AgentWorld,
    CallResult,
    Firing,
    Frame,
    Handoff,
    LoadReading,
    NodeProducer,
    Produced,
    ProducedCall,
    ProducedNode,
    ProducedSpine,
    ProducerContext,
    SourceTable,
)
from reporails_cli.core.platform.dto.xray_graph import (
    HANDED_BACK_OUTCOMES,
    AgentOutcome,
    LoadEvent,
    LoadTrigger,
    NodeKind,
    OutputSource,
    XrayAgentDetail,
    XrayBack,
    XrayDown,
    XrayEdge,
    XrayGiven,
    XrayInContext,
    XrayPrompt,
    XrayUsage,
)
from reporails_cli.core.platform.dto.xray_sources import SourceEntry
from reporails_cli.core.platform.utils.utils import given_path_key
from reporails_cli.core.xray.cost import agent_cost
from reporails_cli.core.xray.derive import (
    build_compactions,
    build_harness,
    epoch,
    first_reply,
    frame_time,
    peak_context,
    replies_of,
    start_loads,
    tokens_of,
)
from reporails_cli.core.xray.graph.compaction_files import file_states
from reporails_cli.core.xray.graph.composition import composition_series
from reporails_cli.core.xray.graph.hook_sources import hook_id
from reporails_cli.core.xray.graph.in_context import build_in_context
from reporails_cli.core.xray.graph.mcp_sources import mcp_id
from reporails_cli.core.xray.graph.port import register
from reporails_cli.core.xray.graph.sources import for_path
from reporails_cli.core.xray.graph.spine import instruction_kinds, restart_reloads

# The id of the main agent's node.
MAIN_ID = "main"

_KIND: NodeKind = "agent"


def _results(group: Sequence[EventRecord], t0: float) -> dict[str, CallResult]:
    """The result of each call among `group`, by the call's id."""
    return {
        record.tool.use_id: CallResult(
            frame_time(t0, record.time) or 0.0, record.tool.chars, record.tool.error is True, record.tool.launch_ack
        )
        for record in group
        if record.event == "tool_result" and record.tool is not None and record.tool.use_id is not None
    }


def _calls(
    group: Sequence[EventRecord], frame: Frame, sources: SourceTable, results: dict[str, CallResult]
) -> tuple[ProducedCall, ...]:
    """Each tool call among `group` with its result joined by id."""
    found: list[ProducedCall] = []
    for record in group:
        tool = record.tool
        if record.event != "tool_call" or tool is None or tool.use_id is None:
            continue
        category = tool.category or "other"
        path = given_path_key(tool.path, frame.anchors) if tool.path else None
        result = results.get(tool.use_id)
        called = frame_time(frame.t0, record.time)
        chars = tool.chars if category == "handback" else None if result is None else result.chars
        found.append(
            ProducedCall(
                t=called or 0.0,
                category=category,
                tool=tool.name or "tool",
                label=f"{tool.name or 'tool'} · {path}" if path else tool.name or "tool",
                source=for_path(sources, tool.path) if tool.path else None,
                mcp_source=mcp_id(tool.server) if tool.server else None,
                failed=result is not None and result.error,
                use_id=tool.use_id,
                fingerprint=tool.fingerprint,
                back_tokens_est=None if chars is None else tokens_of(chars),
                duration_s=None if result is None or called is None else result.t - called,
            )
        )
    return tuple(found)


def _at_start(first: float, time: str) -> bool:
    """Whether a record written at `time` came before the agent's first reply, at `first`."""
    moment = epoch(time)
    return moment is not None and moment < first


def _source_load(entry: SourceEntry | None, t: float | None) -> list[LoadEvent]:
    """A load by the agent's own doing (a run, a read) of the source `entry`; none when it is no source."""
    return [] if entry is None else [LoadEvent(entry.id, t, entry.tokens_est, "agent", None, entry.chars)]


def _attachment_loads(attached: FileAttachment | None, t: float | None, sources: SourceTable) -> list[LoadEvent]:
    """The source a file attachment puts into the context: the whole file for an attachment of its text, an
    unsized load for an edit snippet; none for an attachment that only names a file."""
    if attached is None:
        return []
    sid = for_path(sources, attached.path)
    entry = sources.get(sid) if sid else None
    if entry is None:
        return []
    if attached.kind in WHOLE_FILE_ATTACHMENT_KINDS:
        return [LoadEvent(entry.id, t, entry.tokens_est, "attached", None, entry.chars)]
    if attached.kind == "edited_text_file":
        return [LoadEvent(entry.id, t, None, "attached", None, None)]
    return []


def _harness_loads(record: EventRecord, reading: LoadReading) -> list[LoadEvent]:
    """The MCP servers and the hook a harness record puts into the agent's context."""
    entry = record.harness
    if entry is None:
        return []
    t = frame_time(reading.frame.t0, record.time)
    if entry.kind == "mcp_instructions":
        trigger: LoadTrigger = "session_start" if reading.is_main else "inherited"
        return [LoadEvent(mcp_id(name), t, tokens_of(chars), trigger, None, chars) for name, chars in entry.added]
    if is_note_kind(entry.kind) and entry.event is not None:
        return [LoadEvent(hook_id(entry.label), t, tokens_of(entry.chars), "hook", entry.event, entry.chars)]
    return []


def _record_loads(record: EventRecord, reading: LoadReading) -> list[LoadEvent]:
    """The sources one record puts into the agent's context."""
    if record.event == "instruction_load":
        return _instruction_load(record, reading)
    if record.event == "harness":
        return _harness_loads(record, reading)
    t = frame_time(reading.frame.t0, record.time)
    sources = reading.sources
    if record.event == "skill_run" and record.skill is not None and not record.skill.forked:
        sid = sources.by_run.get(record.skill.name)
        return _source_load(sources.get(sid) if sid else None, t)
    if record.event == "tool_call" and record.tool is not None and record.tool.category == "read" and record.tool.path:
        sid = for_path(sources, record.tool.path)
        return _source_load(sources.get(sid) if sid else None, t)
    return _attachment_loads(record.attachment, t, sources)


def _instruction_load(record: EventRecord, reading: LoadReading) -> list[LoadEvent]:
    load = record.load
    if load is None:
        return []
    sid = for_path(reading.sources, load.path)
    entry = reading.sources.get(sid) if sid else None
    if entry is None:
        return []
    t = frame_time(reading.frame.t0, record.time)
    if load.memory_type == "nested":
        return [LoadEvent(entry.id, t, entry.tokens_est, "path_match", None, entry.chars)]
    early = _at_start(reading.first, record.time)
    trigger: LoadTrigger = "session_start" if reading.is_main else "inherited" if early else "agent"
    return [LoadEvent(entry.id, t, entry.tokens_est, trigger, None, entry.chars)]


def _final_reply(group: Sequence[EventRecord], t0: float) -> AgentReply | None:
    """The text the agent's last assistant record carries; None when that record is a tool call or the agent never
    replied."""
    last = next(
        (record for record in reversed(group) if record.event in ASSISTANT_ROW_KINDS),
        None,
    )
    if last is None or last.reply is None:
        return None
    return AgentReply(frame_time(t0, last.time) or 0.0, last.reply.chars, last.reply.synthetic)


def _firings(group: Sequence[EventRecord], t0: float) -> tuple[Firing, ...]:
    """Each hook firing among `group` that blocked or added text, in time order: a firing that did neither causes no
    load."""
    found = [
        Firing(moment, hook_id(record.hook.label), record.hook.event)
        for record in group
        if record.hook is not None
        and (record.hook.decision == "blocked" or record.hook.chars > 0)
        and (moment := frame_time(t0, record.time)) is not None
    ]
    return tuple(sorted(found))


def _own(key: str, group: list[EventRecord], frame: Frame, context: ProducerContext) -> AgentRecords:
    sources = context.sources
    replies = replies_of(group)
    results = _results(group, frame.t0)
    reading = LoadReading(frame, sources, first_reply(replies.points), key == MAIN_ID)
    loads = tuple(load for record in group for load in _record_loads(record, reading))
    times = tuple(sorted(moment for record in group if (moment := frame_time(frame.t0, record.time)) is not None))
    firings = _firings(group, frame.t0)
    cuts = sorted(
        moment
        for record in group
        if record.event == "post_compact" and (moment := frame_time(frame.t0, record.time)) is not None
    )
    kinds = instruction_kinds(context.vocabulary.source_kinds)
    regrouped = restart_reloads(loads, firings, cuts, times[0] if times else 0.0, by_id=sources.by_id, kinds=kinds)
    return AgentRecords(
        key=key,
        records=group,
        replies=replies,
        results=results,
        calls=_calls(group, frame, sources, results),
        loads=loads,
        compactions=build_compactions(group, replies, frame, file_states(group, sources, regrouped)),
        times=times,
        reply=_final_reply(group, frame.t0),
        firings=firings,
    )


def _given(own: AgentRecords, sources: SourceTable) -> tuple[list[XrayGiven], list[XrayGiven]]:
    """What the agent started with besides its task prompt: its harness items, and the instruction files it loaded
    before its first reply."""
    first = first_reply(own.replies.points)
    harness = [XrayGiven(item.label, item.tokens_est, None) for item in build_harness(own.records, first) or ()]
    loaded: list[XrayGiven] = []
    for record in start_loads(own.records, first):
        entry = sources.get(for_path(sources, record.load.path) or "") if record.load is not None else None
        if entry is not None:
            loaded.append(XrayGiven(entry.name, entry.tokens_est, entry.id))
    return harness, loaded


def _prompts(records: Sequence[EventRecord], t0: float) -> tuple[XrayPrompt, ...]:
    typed = [
        XrayPrompt(record.prompt.id, frame_time(t0, record.time) or 0.0, tokens_of(record.prompt.chars))
        for record in records
        if record.event == "prompt_submit" and record.prompt is not None
    ]
    return tuple(sorted(typed, key=lambda item: item.t))


def _detail(
    own: AgentRecords,
    given: Sequence[XrayGiven],
    handoff: tuple[XrayDown, int | None, AgentOutcome | None, OutputSource | None],
    world: AgentWorld,
    run_type: str | None,
) -> XrayAgentDetail:
    down, back, outcome, source = handoff
    frame = world.frame
    series = tuple((moment - frame.t0, context) for moment, context in own.replies.points)
    peak = peak_context(own.replies.points, own.compactions)
    series_of = composition_series(
        own, world.context.sources.by_id, frame.t0, None if own.key == MAIN_ID else _brief_chars(own.records)
    )
    composition, carried = series_of
    return XrayAgentDetail(
        context_start=series[0][1] if series else None,
        peak=peak,
        series=series,
        down=down,
        back=XrayBack(back, peak // back if outcome == "returned" and peak is not None and back else None, source),
        outcome=outcome,
        given=tuple(given),
        prompts=_prompts(own.records, frame.t0) if own.key == MAIN_ID else (),
        brief=down.task_tokens_est is not None,
        usage=XrayUsage(
            agent_cost(own.records, world.context.prices.models, frame.t0, carried, world.context.sources),
            composition,
        ),
        in_context=build_in_context(own, run_type, series_of, world, _brief_chars(own.records)),
    )


def _run_type(records: Sequence[EventRecord]) -> str | None:
    """The agent type a subagent was launched as; None for the main agent and for a run that names none."""
    return next((r.subagent_type for r in records if r.event == "subagent_run"), None)


def _brief_chars(records: Sequence[EventRecord]) -> int | None:
    """The size in characters of the task brief a subagent was launched with; None when its records hold none."""
    meta = _launch(records)
    return None if meta is None else meta.brief_chars


def _launch(group: Sequence[EventRecord]) -> SubagentMeta | None:
    run = next((record for record in group if record.event == "subagent_run"), None)
    return None if run is None else run.launch


def _parent_of(key: str, metas: dict[str, SubagentMeta | None]) -> str:
    """The node a subagent hangs under: its launching subagent when the records hold one whose own launchers do not
    lead back to it, else the main agent."""
    meta = metas[key]
    parent = None if meta is None else meta.parent_id
    seen = {key}
    current = parent
    while current is not None and current in metas:
        if current in seen:
            return MAIN_ID
        seen.add(current)
        above = metas[current]
        current = None if above is None else above.parent_id
    return parent if parent is not None and parent in metas else MAIN_ID


def _acknowledges_launch(meta: SubagentMeta | None, result: CallResult | None) -> bool:
    """Whether the parent's result for the subagent only acknowledges a background launch."""
    return (meta is not None and meta.background) or (result is not None and result.launch_ack)


def _answered(meta: SubagentMeta | None, result: CallResult | None) -> bool:
    """Whether the parent's call for the subagent came back without an error and without the launch of a background
    run."""
    return result is not None and not result.error and not _acknowledges_launch(meta, result)


def _outcome(meta: SubagentMeta | None, own: AgentRecords, result: CallResult | None, live: bool) -> AgentOutcome:
    if own.handback is not None:
        return "returned"
    if meta is not None and meta.stopped:
        return "stopped"
    if (result is not None and result.error) or (own.reply is not None and own.reply.synthetic):
        return "failed"
    if _answered(meta, result) or (own.reply is not None and not live):
        return "returned"
    return "running" if live else "no_handback"


def _back(
    meta: SubagentMeta | None, own: AgentRecords, result: CallResult | None, outcome: AgentOutcome
) -> tuple[int | None, float | None, OutputSource | None]:
    """The size in tokens of what came back to the parent, when, and which source it was sized from, known only for
    a subagent that returned or failed: its hand-back, else the text it ended on, else the parent's result unless
    that result only acknowledged a background launch."""
    if outcome not in HANDED_BACK_OUTCOMES:
        return None, None, None
    handback = own.handback
    if handback is not None:
        return handback.back_tokens_est, handback.t, "handback"
    if outcome == "returned" and own.reply is not None and not _answered(meta, result):
        return tokens_of(own.reply.chars), own.reply.t, "reply"
    if result is not None and result.chars is not None and not _acknowledges_launch(meta, result):
        return tokens_of(result.chars), result.t, "result"
    return None, None, None


def main_records(records: Sequence[EventRecord]) -> list[EventRecord]:
    """The records of the main agent's own file."""
    return [record for record in records if record.subagent_id is None]


def _spine(own: AgentRecords, series: tuple[tuple[float, int], ...]) -> ProducedSpine:
    return ProducedSpine(series, own.loads, own.calls, own.compactions, own.times, own.firings)


def _main_node(own: AgentRecords, world: AgentWorld) -> ProducedNode:
    harness, loaded = _given(own, world.context.sources)
    given = [*harness, *loaded]
    down = XrayDown(None, sum(item.tokens_est or 0 for item in given))
    detail = _detail(own, given, (down, None, None, None), world, None)
    return ProducedNode(
        id=MAIN_ID,
        kind=_KIND,
        parent=None,
        name=world.context.vocabulary.root.name,
        type=world.context.vocabulary.root.type,
        start=0.0,
        end=world.session_end,
        detail=detail,
        spine=_spine(own, detail.series),
    )


def _workflow_handoff(
    end: float, status: WorkflowStatus, result_chars: int | None, live: bool
) -> tuple[AgentOutcome, tuple[int | None, float | None, OutputSource | None]]:
    """How an agent of a workflow run ended and what it handed back: the output of `result_chars` characters the run
    accepted from it, at its last record (`end`); with none, stopped when the run was stopped, running while the run
    and the session go on."""
    if result_chars is not None:
        return "returned", (tokens_of(result_chars), end, "handback")
    if status == "killed":
        return "stopped", (None, None, None)
    return ("running" if live and status == "running" else "no_handback"), (None, None, None)


def _handoff(
    own: AgentRecords, parent: AgentRecords, meta: SubagentMeta | None, down: XrayDown, world: AgentWorld
) -> Handoff:
    use_id = None if meta is None else meta.tool_use_id
    result = parent.results.get(use_id) if use_id is not None else None
    launch = next((call for call in parent.calls if call.use_id == use_id), None) if use_id is not None else None
    workflow = world.context.workflows.agent(own.key)
    if workflow is None:
        outcome = _outcome(meta, own, result, world.frame.live)
        back = _back(meta, own, result, outcome)
    else:
        status, agent = workflow
        outcome, back = _workflow_handoff(own.end, status, agent.result_chars, world.frame.live)
    return Handoff(down, back[0], own.start if launch is None else launch.t, back[1], outcome, back[2])


def _subagent_given(
    own: AgentRecords, meta: SubagentMeta | None, run_type: str | None, world: AgentWorld
) -> tuple[int | None, list[XrayGiven], XrayDown]:
    """A subagent's task prompt size, everything it was given in order (the task prompt, its agent definition file,
    the instruction files it loaded, its harness items) and what went down."""
    harness, loaded = _given(own, world.context.sources)
    task = None if meta is None or meta.brief_chars is None else tokens_of(meta.brief_chars)
    definition = world.frame.agent_files.get(run_type or "")
    inherited = [
        *([] if definition is None else [XrayGiven(run_type or "", tokens_of(definition), None)]),
        *loaded,
        *harness,
    ]
    given = [*([] if task is None else [XrayGiven("task prompt", task, None)]), *inherited]
    return task, given, XrayDown(task, sum(item.tokens_est or 0 for item in inherited))


def _sub_node(
    own: AgentRecords, parent: AgentRecords, meta: SubagentMeta | None, world: AgentWorld
) -> tuple[ProducedNode, XrayEdge]:
    run_type = _run_type(own.records)
    task, given, down = _subagent_given(own, meta, run_type, world)
    handoff = _handoff(own, parent, meta, down, world)
    detail = _detail(own, given, (down, handoff.back, handoff.outcome, handoff.source), world, run_type)
    node = ProducedNode(
        id=own.key,
        kind=_KIND,
        parent=parent.key,
        name=(None if meta is None else meta.description) or run_type or own.key,
        type=run_type,
        start=own.start,
        end=own.end,
        detail=detail,
        spine=_spine(own, detail.series),
    )
    edge = XrayEdge(
        parent.key,
        own.key,
        (task or 0) + down.inherited_tokens_est,
        handoff.back,
        handoff.out_t,
        handoff.back_t,
        handoff.outcome,
    )
    return node, edge


def _groups(records: Sequence[EventRecord]) -> dict[str, list[EventRecord]]:
    """The records of each agent by its key: the main agent's, then each subagent's."""
    groups: dict[str, list[EventRecord]] = {MAIN_ID: main_records(records)}
    for record in records:
        if record.subagent_id is not None:
            groups.setdefault(record.subagent_id, []).append(record)
    return groups


def _world(records: Sequence[EventRecord], frame: Frame, context: ProducerContext) -> AgentWorld:
    """What every agent of `records` is read against."""
    times = sorted(moment for record in records if (moment := frame_time(frame.t0, record.time)) is not None)
    return AgentWorld(frame, context, times[-1] if times else 0.0)


def agent_context_at(
    records: Sequence[EventRecord], frame: Frame, context: ProducerContext, agent: str, moment: float
) -> XrayInContext | None:
    """What the context of the agent keyed `agent` held at its last reply at or before `moment`; None for an agent
    `records` hold none of and for a moment before its first reply."""
    group = _groups(records).get(agent)
    if group is None:
        return None
    own = _own(agent, group, frame, context)
    brief = _brief_chars(own.records)
    series = composition_series(own, context.sources.by_id, frame.t0, brief)
    return build_in_context(own, _run_type(own.records), series, _world(records, frame, context), brief, moment=moment)


def produce_agents(records: Sequence[EventRecord], frame: Frame, context: ProducerContext) -> Produced:
    """The agent nodes of `records`, the main agent first and the subagents in launch order, and one edge from each
    subagent's parent to it."""
    owns = {key: _own(key, group, frame, context) for key, group in _groups(records).items()}
    world = _world(records, frame, context)
    metas = {key: _launch(own.records) for key, own in owns.items() if key != MAIN_ID}
    nodes = [_main_node(owns[MAIN_ID], world)]
    edges: list[XrayEdge] = []
    for key in sorted(metas, key=lambda item: (owns[item].start, item)):
        node, edge = _sub_node(owns[key], owns[_parent_of(key, metas)], metas[key], world)
        nodes.append(node)
        edges.append(edge)
    return Produced(tuple(nodes), tuple(edges))


register(NodeProducer(_KIND, produce_agents))
