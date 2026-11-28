"""The rows of what an agent's context held at one of its replies: the task prompt, the agent definition, the
sources and hooks loaded by then, and the tail of measured or estimated shares that makes up the rest of its total.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace

from reporails_cli.core.platform.dto.events import EventRecord
from reporails_cli.core.platform.dto.xray import AdapterVocabulary, XrayContextVocabulary, XrayTriggerInfo
from reporails_cli.core.platform.dto.xray_build import AgentRecords, AgentWorld, ProducedNode, SourceTable
from reporails_cli.core.platform.dto.xray_compaction import XrayCompaction
from reporails_cli.core.platform.dto.xray_composition import (
    COMPOSITION_KEYS,
    REMAINDER_KEY,
    CarriedReply,
    ReplyComposition,
    RequestMeasure,
    XrayComposition,
)
from reporails_cli.core.platform.dto.xray_graph import (
    INJECTED_TRIGGERS,
    LoadEvent,
    XrayContextRow,
    XrayInContext,
)
from reporails_cli.core.platform.dto.xray_own import (
    LISTED,
    LISTING_KEYS,
    ContextKey,
    XrayListed,
    XrayOwnContext,
    XrayRowMeasure,
)
from reporails_cli.core.platform.dto.xray_sources import SourceEntry, XrayContextText
from reporails_cli.core.xray.graph.builtin import own_context
from reporails_cli.core.xray.graph.compaction_files import restore_moments
from reporails_cli.core.xray.graph.composition import count_text, listing_chars, share, tokens_at, tool_share
from reporails_cli.core.xray.graph.sources import source_label


def _row(key: ContextKey, entry: SourceEntry, t: float | None, tokens: int, reason: str) -> XrayContextRow:
    findings = None if entry.findings is None else entry.findings.count
    return XrayContextRow(key, entry.id, entry.kind, source_label(entry), reason, tokens, t, findings)


def _dropped_at(compactions: Sequence[XrayCompaction], reply_t: float) -> float:
    """The time of the last of `compactions` before `reply_t`, which empties the hook notes; a load stamped with
    that very instant is what the compaction's aftermath loads, so it is carried."""
    return max((item.t for item in compactions if item.t < reply_t), default=float("-inf"))


def _since_compaction(loads: Sequence[LoadEvent], cuts: Sequence[float]) -> LoadEvent:
    """The first of a source's `loads` (in time order) at or after the last of the compactions `cuts` that came at
    or before its latest load: the load that put the source into the agent's context then."""
    cut = max((at for at in cuts if at <= (loads[-1].t or 0.0)), default=float("-inf"))
    return next(load for load in loads if (load.t or 0.0) >= cut)


def _restores(own: AgentRecords, reply_t: float, sources: SourceTable, t0: float) -> dict[str, float]:
    """The moment (seconds into the session) each file the last compaction before `reply_t` restored whole came back
    at. The transcript stamps that before the compaction's own record, so the load that put such a file into the
    context is this one, not one before the compaction."""
    index = sum(1 for item in own.compactions if item.t < reply_t) - 1
    if index < 0:
        return {}
    back = {item.source for item in own.compactions[index].files if item.state == "restored"}
    if not back:
        return {}
    return {
        source: moment - t0 for source, moment in restore_moments(own.records, sources)[index].items() if source in back
    }


def _restore_load(loads: Sequence[LoadEvent], moment: float | None) -> LoadEvent | None:
    """The attachment among `loads` that came at `moment`; None when `moment` is None or none did."""
    if moment is None:
        return None
    return next((item for item in loads if item.trigger == "attached" and abs((item.t or 0.0) - moment) < 1e-6), None)


def _first_loads(
    own: AgentRecords, reply_t: float, carried: dict[str, int], world: AgentWorld
) -> list[tuple[LoadEvent, SourceEntry]]:
    """The load of each source that was in the agent's context at the reply (a carried source or an MCP server) that
    put it there, counting from the last compaction that held it, or the restore of a file that compaction restored.
    A hook counts from its first firing after the last compaction before `reply_t`."""
    sources = world.context.sources
    restores = _restores(own, reply_t, sources, world.frame.t0)
    dropped = _dropped_at(own.compactions, reply_t)
    cuts = sorted(item.t for item in own.compactions if item.t < reply_t)
    by_source: dict[str, list[LoadEvent]] = {}
    for load in sorted(
        (item for item in own.loads if item.t is not None and item.t <= reply_t), key=lambda i: i.t or 0
    ):
        by_source.setdefault(load.source, []).append(load)
    found: list[tuple[LoadEvent, SourceEntry]] = []
    for source, loads in by_source.items():
        entry = sources.get(source)
        if entry is None or not (entry.kind == "mcp" or source in carried):
            continue
        load = _restore_load(loads, restores.get(source)) or _since_compaction(loads, cuts)
        if entry.kind == "hook" and (load.t or 0.0) < dropped:
            continue
        found.append((load, entry))
    return sorted(found, key=lambda item: item[0].t or 0.0)


def _hook_reason(texts: Sequence[XrayContextText]) -> Callable[[int], str]:
    """The reason a hook row gives for a number of firings, in the wording of `texts` for one firing or several."""
    text = next(item for item in texts if item.key == "hooks")
    return lambda count: count_text(text.reason, text.reason_once, count) or text.reason


def _trigger_labels(triggers: Sequence[XrayTriggerInfo]) -> dict[str, str]:
    """The wording of each way a source loads."""
    return {item.key: item.label for item in triggers}


def _fire_counts(own: AgentRecords, reply_t: float) -> dict[str, int]:
    """How many times each source loaded by `reply_t`, counting from the last compaction before it."""
    dropped = _dropped_at(own.compactions, reply_t)
    fires: dict[str, int] = {}
    for load in own.loads:
        if load.t is not None and dropped <= load.t <= reply_t:
            fires[load.source] = fires.get(load.source, 0) + 1
    return fires


def _source_rows(
    own: AgentRecords, reply_t: float, carried: dict[str, int], world: AgentWorld, measured: RequestMeasure | None
) -> tuple[list[XrayContextRow], list[XrayContextRow], int, int]:
    """The rows of the sources the agent had loaded by `reply_t`, inherited ones first then by time, the rows of
    the hooks among them, the tokens of the MCP servers among the first, and the tokens of the rows whose text
    Claude Code sent as a message of its own (the MCP servers, the hooks, and the files loaded by a trigger that
    injects them). The carried characters become tokens at the scale of `measured`, or at the estimate's four
    characters to a token when it is None."""
    triggers = _trigger_labels(world.context.vocabulary.triggers)
    reason = _hook_reason(world.context.vocabulary.context.texts)
    fires = _fire_counts(own, reply_t)
    loaded: list[tuple[LoadEvent, XrayContextRow]] = []
    hooks: list[XrayContextRow] = []
    mcp = 0
    injected = 0
    for load, entry in _first_loads(own, reply_t, carried, world):
        tokens = tokens_at((load.chars or 0) if entry.kind == "mcp" else carried[entry.id], measured)
        if entry.kind == "mcp":
            mcp += tokens
        if entry.kind == "hook" or load.trigger in INJECTED_TRIGGERS or entry.kind == "mcp":
            injected += tokens
        if entry.kind == "hook":
            hooks.append(_row("hooks", entry, load.t, tokens, reason(fires[entry.id])))
        else:
            loaded.append((load, _row("source", entry, load.t, tokens, triggers.get(load.trigger, ""))))
    loaded.sort(key=lambda item: (item[0].trigger != "inherited", item[0].t or 0.0))
    return [row for _, row in loaded], hooks, mcp, injected


def _definition_row(
    run_type: str | None, start: float, world: AgentWorld, measured: RequestMeasure | None
) -> XrayContextRow | None:
    """The row of the agent definition a subagent was launched from, its file size in tokens at the scale of
    `measured` (four bytes to a token when None); None for the main agent and for a type with no readable
    definition file."""
    size = world.frame.agent_files.get(run_type or "")
    entry = next(
        (item for item in world.context.sources.entries if item.kind == "agent" and item.name == run_type), None
    )
    if size is None or entry is None:
        return None
    reason = next((item.label for item in world.context.vocabulary.triggers if item.key == "inherited"), "")
    return XrayContextRow(
        "source", entry.id, entry.kind, source_label(entry), reason, tokens_at(size, measured), start, None
    )


def _opening_rows(
    own: AgentRecords,
    run_type: str | None,
    brief_chars: int | None,
    *,
    reply_t: float,
    carried: CarriedReply,
    texts: dict[ContextKey, XrayContextText],
    world: AgentWorld,
) -> tuple[list[XrayContextRow], int, int, int]:
    """The rows before the coding agent's own context: the task prompt (a subagent), the agent definition, the
    sources loaded by the reply (inherited first, then by time) and the hooks that fired, sized from the characters
    `carried` holds; with the tokens of the MCP servers among the sources, of the definition, and of the rows Claude
    Code sent as messages of its own."""
    sources, hooks, mcp, injected = _source_rows(own, reply_t, carried.by_source, world, carried.measured)
    definition = _definition_row(run_type, own.start, world, carried.measured)
    rows: list[XrayContextRow] = []
    if brief_chars is not None:
        task = texts["task"]
        rows.append(
            XrayContextRow(
                "task", None, None, task.label, task.reason, tokens_at(brief_chars, carried.measured), own.start, None
            )
        )
    rows.extend([] if definition is None else [definition])
    rows.extend([*sources, *hooks])
    return rows, mcp, 0 if definition is None else definition.tokens_est, injected


def _closing_rows(
    reply: ReplyComposition,
    opening: Sequence[XrayContextRow],
    taken: tuple[int, int],
    texts: dict[ContextKey, XrayContextText],
) -> list[XrayContextRow]:
    """The coding agent's own context and the conversation with the tool results, which take what the estimates
    leave of the measured total, the conversation row at 0 when the estimates overshoot it. `taken` is the tokens
    of the MCP servers and of the definition, which the coding agent's own context does not count."""
    built = reply.parts[COMPOSITION_KEYS.index(REMAINDER_KEY)] + reply.parts[COMPOSITION_KEYS.index("skill_listing")]
    builtin = texts["builtin"]
    own_row = XrayContextRow(
        "builtin", None, None, builtin.label, builtin.reason, max(0, built - sum(taken)), None, None
    )
    left = reply.total - sum(row.tokens_est for row in opening) - own_row.tokens_est
    rest = texts["rest"]
    return [own_row, XrayContextRow("rest", None, None, rest.label, rest.reason, max(0, left), None, None)]


def _measured_shares(
    measured: RequestMeasure, defined: int, definition: str
) -> list[tuple[ContextKey, int, XrayRowMeasure | None]]:
    """The system prompt, tool definitions and tool calls and results of a measured request as rows: each share
    of the request's characters at its scale, the system prompt less what an earlier row already lists (`defined`,
    the agent definition, worded `definition`), the tool row with the images of the tool results added."""
    size, scale = measured.size, measured.scale
    system, tools = share(size.system_chars, scale), share(size.tools_chars, scale)
    io_chars = size.parts.tool_calls + size.parts.tool_results
    inside = min(defined, system)
    return [
        (
            "system_prompt",
            max(0, system - defined),
            XrayRowMeasure(size.system_chars, 0, inside, (XrayListed(definition, inside, True),) if inside else ()),
        ),
        ("tool_definitions", tools, XrayRowMeasure(size.tools_chars, 0, 0)),
        (
            "tool_io",
            tool_share(measured),
            XrayRowMeasure(io_chars, measured.result_images, 0),
        ),
    ]


def _harness_row(
    key: ContextKey,
    chars: int,
    names: dict[ContextKey, str],
    scale: float,
    *,
    taken: tuple[XrayListed, ...] = (),
) -> XrayContextRow:
    """The row of `chars` characters of a measured request at its `scale`, less the tokens the `taken` rows
    already list."""
    tokens = share(chars, scale)
    inside = sum(item.tokens for item in taken)
    return XrayContextRow(
        key,
        None,
        None,
        names[key],
        "",
        max(0, tokens - inside),
        None,
        None,
        XrayRowMeasure(chars, 0, min(inside, tokens), taken),
    )


def _listing_rows(
    records: Sequence[EventRecord], t0: float, reply_t: float, scale: float, names: dict[ContextKey, str]
) -> list[XrayContextRow]:
    """The rows of the agent listing, the deferred tools and the session context at the characters each held by
    the reply at `reply_t`; a listing of no characters is left out."""
    sized = ((key, listing_chars(records, t0, LISTED[key], reply_t)) for key in LISTING_KEYS)
    return [_harness_row(key, chars, names, scale) for key, chars in sized if chars > 0]


def _harness_shares(
    records: Sequence[EventRecord],
    t0: float,
    reply: ReplyComposition,
    injected: tuple[XrayListed, ...],
    names: dict[ContextKey, str],
) -> list[XrayContextRow]:
    """The rows of a reply's own measured request beyond the system prompt, tool definitions and tool calls: the
    agent listing, the deferred tools and the session context at the characters each held by the reply, the
    agent's thinking, and the other messages Claude Code sent (the share of the request's message notes that no
    row above lists: the `injected` rows of sources and hooks, the skills listing and the three listings). A row
    of no characters is left out."""
    measured = reply.measure
    if measured is None:
        return []
    size, scale = measured.size, measured.scale
    rows = _listing_rows(records, t0, reply.t, scale, names)
    skills = reply.parts[COMPOSITION_KEYS.index("skill_listing")]
    listed = tuple(
        item
        for item in (
            *injected,
            XrayListed(names["skill_listing"], skills, False),
            *(XrayListed(names[row.key], row.tokens_est, False) for row in rows),
        )
        if item.tokens > 0
    )
    if size.parts.thinking > 0:
        rows.append(_harness_row("thinking", size.parts.thinking, names, scale))
    if size.parts.notes > 0:
        rows.append(_harness_row("harness_other", size.parts.notes, names, scale, taken=listed))
    return rows


def _absorb_rounding(rows: list[XrayContextRow], surplus: int) -> list[XrayContextRow]:
    """`rows` with a negative `surplus` (the rounding of each row to whole tokens) taken off the largest one."""
    big = max(range(len(rows)), key=lambda i: rows[i].tokens_est)
    return [replace(row, tokens_est=row.tokens_est + surplus) if i == big else row for i, row in enumerate(rows)]


def _measured_rows(
    measured: RequestMeasure,
    reply: ReplyComposition,
    opening: Sequence[XrayContextRow],
    defined: int,
    *,
    texts: dict[ContextKey, XrayContextText],
    names: dict[ContextKey, str],
    extra: Sequence[XrayContextRow],
    own_request: bool = True,
) -> list[XrayContextRow]:
    """The rows after the opening ones for a measured peak: the system prompt without the agent definition (already
    listed above), the tool definitions, the tool calls and results, the skills listing when the reply held one,
    the `extra` rows of the reply's own request, and the conversation, which takes what is left of the total, at 0
    when the rest overshoots it. A reply whose own request was not recorded (`own_request` False) takes the sizes
    of the newest earlier measured request for the system prompt and the tool definitions only, and its
    conversation row keeps the tool calls and results."""
    shares = _measured_shares(measured, defined, texts["definition"].label)
    shares = shares if own_request else [item for item in shares if item[0] != "tool_io"]
    listing = reply.parts[COMPOSITION_KEYS.index("skill_listing")]
    if listing > 0:
        shares.append(("skill_listing", listing, None))
    rows = [
        XrayContextRow(
            key, None, None, names[key], texts[key].reason if key in texts else "", tokens, None, None, row_measure
        )
        for key, tokens, row_measure in shares
    ]
    rows.extend(extra)
    left = reply.total - sum(row.tokens_est for row in (*opening, *rows))
    if own_request and -len(rows) - len(opening) <= left < 0:
        rows, left = _absorb_rounding(rows, left), 0
    rest = texts["conversation" if own_request else "rest"]
    return [*rows, XrayContextRow("rest", None, None, rest.label, rest.reason, max(0, left), None, None)]


def _tail_rows(
    reply: ReplyComposition,
    opening: Sequence[XrayContextRow],
    taken: tuple[int, int],
    *,
    texts: dict[ContextKey, XrayContextText],
    names: dict[ContextKey, str],
    extra: Sequence[XrayContextRow],
) -> list[XrayContextRow]:
    """The rows after the opening ones: the shares of the request the reply is sized from (its own, else the latest
    complete one before it), or the estimated closing rows when none sizes it."""
    if reply.sized is None:
        return _closing_rows(reply, opening, taken, texts)
    return _measured_rows(
        reply.sized, reply, opening, taken[1], texts=texts, names=names, extra=extra, own_request=reply.measured
    )


def _row_names(context: XrayContextVocabulary) -> dict[ContextKey, str]:
    """The label of each kind of "in context" row, as the vocabulary words it."""
    return {item.key: item.label for item in context.texts} | {item.key: item.label for item in context.builtin}


def _own_and_rows(
    records: Sequence[EventRecord],
    world: AgentWorld,
    reply: ReplyComposition,
    opening: Sequence[XrayContextRow],
    *,
    taken: tuple[int, int],
    injected: int,
    texts: dict[ContextKey, XrayContextText],
) -> tuple[XrayOwnContext, tuple[XrayContextRow, ...]]:
    """The coding agent's own context as one group, and the rows that stay: the `opening` rows, then the tail."""
    names = _row_names(world.context.vocabulary.context)
    hooks = sum(row.tokens_est for row in opening if row.key == "hooks")
    named = (XrayListed(texts["source"].label, injected - hooks, False), XrayListed(texts["hooks"].label, hooks, False))
    extra = _harness_shares(records, world.frame.t0, reply, named, names)
    tail = _tail_rows(reply, opening, taken, texts=texts, names=names, extra=extra)
    group, kept = own_context(tail, records, world.frame.t0, reply, world.context.vocabulary.context)
    return group, (*opening, *kept)


def _reply_context(
    own: AgentRecords,
    run_type: str | None,
    world: AgentWorld,
    reply: ReplyComposition,
    *,
    brief_chars: int | None,
    carried: CarriedReply,
    latest: bool,
) -> XrayInContext:
    """What the agent's context held at `reply`, one of its replies (`latest` when it is the last)."""
    texts = {item.key: item for item in world.context.vocabulary.context.texts}
    rows, mcp, defined, injected = _opening_rows(
        own, run_type, brief_chars, reply_t=reply.t, carried=carried, texts=texts, world=world
    )
    group, shown = _own_and_rows(own.records, world, reply, rows, taken=(mcp, defined), injected=injected, texts=texts)
    return XrayInContext(
        reply.t,
        latest,
        reply.total,
        shown,
        group,
        sum(row.tokens_est for row in shown) + group.tokens_est != reply.total,
        reply.measured,
        None if reply.measured else texts["estimated"].reason,
        None if reply.sized is None else reply.sized.size.request_id,
        None if reply.sized is None else reply.sized.scale,
    )


def build_in_context(
    own: AgentRecords,
    run_type: str | None,
    series: tuple[XrayComposition, tuple[CarriedReply, ...]],
    world: AgentWorld,
    brief_chars: int | None,
    *,
    moment: float | None = None,
) -> XrayInContext | None:
    """What the agent's context held at its reply at or before `moment` (its latest reply when `moment` is None),
    counted from the last compaction before that reply: its task prompt (a subagent), its definition, the sources
    loaded by then (inherited first, then by time), the hooks that fired, the tool calls and results, and the
    conversation as what is left, with the coding agent's own context as one group beside them. A reply whose
    request was recorded holds the group's items as measured shares of that request. A reply whose request was not
    recorded, after a complete one, holds that earlier request's system prompt, tool definitions and skills listing
    (the request and its tokens per character are named), and the conversation and tool results as what is left,
    labelled an estimate. With no complete request before it, the group is the estimated system prompt and
    listings, and the conversation and tool results take what the estimates leave. The rows and the group may
    overshoot the total; the last row is then 0 and `over` is set. None when the agent has no such reply."""
    composition, carried = series
    index = composition.reply_at(moment)
    if index is None:
        return None
    latest = index == len(composition.replies) - 1
    return _reply_context(
        own, run_type, world, composition.replies[index], brief_chars=brief_chars, carried=carried[index], latest=latest
    )


def source_reasons(
    nodes: Sequence[ProducedNode], by_id: Mapping[str, SourceEntry], vocabulary: AdapterVocabulary
) -> dict[str, str]:
    """For each source an agent had, why: the reason of its row in the first agent's latest list that words one,
    else, for a hook, the wording of its firings in that agent's session and, for any other source, the wording of
    the way its first recorded load came."""
    labels = _trigger_labels(vocabulary.triggers)
    reason = _hook_reason(vocabulary.context.texts)
    why: dict[str, str] = {}
    for node in nodes:
        latest = node.detail.in_context
        for row in () if latest is None else latest.rows:
            if row.source is not None and row.reason:
                why.setdefault(row.source, row.reason)
    for node in nodes:
        fired = Counter(load.source for load in node.spine.loads)
        for load in node.spine.loads:
            entry = by_id.get(load.source)
            if entry is None or load.source in why:
                continue
            if entry.kind == "hook":
                why[load.source] = reason(fired[load.source])
            elif load.trigger in labels:
                why[load.source] = labels[load.trigger]
    return why
