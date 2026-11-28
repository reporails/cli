"""The facts every node with a spine has, read from its loads and calls whatever its kind."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Mapping, Sequence
from itertools import pairwise

from reporails_cli.core.platform.dto.events import ToolCategory
from reporails_cli.core.platform.dto.xray import XraySourceKindInfo
from reporails_cli.core.platform.dto.xray_build import Firing, ProducedCall, ProducedNode, ProducedSpine, SourceTable
from reporails_cli.core.platform.dto.xray_compaction import XrayCompaction
from reporails_cli.core.platform.dto.xray_composition import COMPOSITION_KEYS, SPOKEN_KEYS, XrayComposition
from reporails_cli.core.platform.dto.xray_graph import (
    ClusterItem,
    LoadEvent,
    SourceKind,
    XrayBreak,
    XrayCall,
    XrayFailureRun,
    XrayGroupFile,
    XrayHookStretch,
    XrayLoadGroup,
    XrayMcpCluster,
    XraySlot,
    XrayToolCount,
    XrayWithheld,
    XrayWithheldSource,
)
from reporails_cli.core.platform.dto.xray_sources import SourceEntry

# MCP calls to one server merge into one cluster while the gap to the one before is at most this share of the
# node's span.
CLUSTER_GAP_SHARE = 0.09

# Instruction loads of one agent close together make a group when each is at most this many seconds after the one
# before, whatever the agent's span; a hook's firing causes a group when it came at most this many seconds before
# the group's first load.
LOAD_GROUP_GAP_S = 30.0

# A compaction restarts an agent's context: what is in the context after it is the segment after it. The loads a
# session start stamps up to this many seconds before the compaction belong to that segment too.
RESTART_S = 5.0

# Loads of one hook in a run that make a stretch rather than separate loads.
HOOK_STRETCH_MIN = 2

# Shell calls in a row with one command, all failed, that make a failure run.
FAILURE_RUN_MIN = 3

# A stretch with no record this long (seconds) is a break.
BREAK_S = 1800.0


def cuts_of(compactions: Sequence[XrayCompaction]) -> tuple[float, ...]:
    """When a node's `compactions` ran."""
    return tuple(compaction.t for compaction in compactions)


def segment_of(cuts: Sequence[float], t: float, *, restarting: bool = False) -> int:
    """The segment of a node's context at `t`: how many of its compactions (`cuts`) came at or before it, and for
    something a session start loaded (`restarting`) also those up to `RESTART_S` seconds after it. The one rule
    every load, call, group, launch and run is placed in a segment by."""
    return sum(1 for cut in cuts if cut <= t or (restarting and cut - t <= RESTART_S))


def load_segment(cuts: Sequence[float], start: float, load: LoadEvent) -> int:
    """The segment of a node's context a load is in; a load with no time is at the node's `start`."""
    restarting = load.trigger == "session_start" or load.event == "SessionStart"
    return segment_of(cuts, start if load.t is None else load.t, restarting=restarting)


def instruction_kinds(source_kinds: Sequence[XraySourceKindInfo]) -> frozenset[SourceKind]:
    """The source kinds of `source_kinds` that the vocabulary marks as instructions."""
    return frozenset(kind.key for kind in source_kinds if kind.instructions)


def had_sources(spine: ProducedSpine) -> list[str]:
    """The ids of the sources that entered the context of the node `spine` belongs to, in the order they first did:
    its loads, and the MCP servers whose results it took in."""
    ids = [load.source for load in spine.loads]
    ids.extend(call.mcp_source for call in spine.calls if call.mcp_source is not None)
    return list(dict.fromkeys(ids))


def _agent_slot(node_type: str | None, launched: bool, entries: Sequence[SourceEntry]) -> list[int]:
    """The `agent` slot of a node of type `node_type`: a launched node has its own definition (count 1, that
    definition's findings) or none when its type is built in; the root received the listing of every definition."""
    definitions = [entry for entry in entries if entry.kind == "agent"]
    if not launched:
        return [len(definitions), 0]
    own = next((entry for entry in definitions if node_type is not None and entry.name == node_type), None)
    if own is None:
        return [0, 0]
    return [1, 0 if own.findings is None else own.findings.count]


def slots(
    node_type: str | None,
    launched: bool,
    had: Sequence[str],
    sources: SourceTable,
    source_kinds: Sequence[XraySourceKindInfo],
) -> dict[SourceKind, XraySlot]:
    """For each of `source_kinds`, how many sources of it a node of type `node_type` had and their findings
    together; `launched` is whether a parent launched the node."""
    counts = {kind.key: [0, 0] for kind in source_kinds}
    for source_id in had:
        entry = sources.get(source_id)
        if entry is None or entry.kind not in counts:
            continue
        counts[entry.kind][0] += 1
        counts[entry.kind][1] += 0 if entry.findings is None else entry.findings.count
    if "agent" in counts:
        counts["agent"] = _agent_slot(node_type, launched, sources.entries)
    return {kind: XraySlot(count, findings) for kind, (count, findings) in counts.items()}


def tools(calls: Sequence[ProducedCall]) -> tuple[XrayToolCount, ...]:
    """A node's `calls` counted per tool with how many failed, the most called first and equals by tool name."""
    counts: dict[tuple[str, ToolCategory], list[int]] = {}
    for call in calls:
        entry = counts.setdefault((call.tool, call.category), [0, 0])
        entry[0] += 1
        entry[1] += call.failed
    rows = [XrayToolCount(tool, category, calls, failed) for (tool, category), (calls, failed) in counts.items()]
    return tuple(sorted(rows, key=lambda item: (-item.calls, item.tool)))


def track_calls(spine: ProducedSpine) -> tuple[XrayCall, ...]:
    """Every call of the node, in time order."""
    cuts = cuts_of(spine.compactions)
    return tuple(
        XrayCall(
            t=call.t,
            category=call.category,
            tool=call.tool,
            label=call.label,
            source=call.source,
            failed=call.failed,
            use_id=call.use_id,
            duration_s=call.duration_s,
            server=call.mcp_source,
            result_tokens_est=call.back_tokens_est,
            segment=segment_of(cuts, call.t),
        )
        for call in sorted(spine.calls, key=lambda item: item.t)
    )


def _gap(node: ProducedNode) -> float:
    """The most seconds between two items of one run: `CLUSTER_GAP_SHARE` of the node's span."""
    return CLUSTER_GAP_SHARE * (node.end - node.start)


def _runs(items: Sequence[ClusterItem], limit: float) -> list[list[ClusterItem]]:
    """`items` grouped by key and segment, each group split into runs of items close together in time: the gap to
    the item before is at most `limit` seconds."""
    groups: dict[tuple[str, int], list[list[ClusterItem]]] = {}
    for item in sorted(items, key=lambda entry: entry.t):
        runs = groups.setdefault((item.key, item.segment), [])
        if runs and item.t - runs[-1][-1].t <= limit:
            runs[-1].append(item)
        else:
            runs.append([item])
    return [run for runs in groups.values() for run in runs]


def mcp_clusters(node: ProducedNode) -> tuple[XrayMcpCluster, ...]:
    """The node's MCP calls per server, merged into clusters of calls close together in time."""
    cuts = cuts_of(node.spine.compactions)
    items = [
        ClusterItem(call.mcp_source, call.t, call.back_tokens_est or 0, number, segment_of(cuts, call.t))
        for number, call in enumerate(node.spine.calls)
        if call.mcp_source is not None
    ]
    clusters = [
        XrayMcpCluster(run[0].key, run[0].t, run[-1].t, len(run), sum(item.tokens for item in run), run[0].segment)
        for run in _runs(items, _gap(node))
    ]
    return tuple(sorted(clusters, key=lambda item: item.first))


def hook_stretches(
    node: ProducedNode, by_id: Mapping[str, SourceEntry]
) -> tuple[tuple[XrayHookStretch, ...], frozenset[int]]:
    """The node's hook loads that came close together, a run of two or more per hook as one stretch, and the
    positions in `node.spine.loads` of the loads that went into a stretch."""
    cuts = cuts_of(node.spine.compactions)
    items = [
        ClusterItem(load.source, load.t, load.tokens_est or 0, number, load_segment(cuts, node.start, load))
        for number, load in enumerate(node.spine.loads)
        if load.t is not None and (entry := by_id.get(load.source)) is not None and entry.kind == "hook"
    ]
    stretches = [
        (
            XrayHookStretch(
                run[0].key, run[0].t, run[-1].t, len(run), sum(item.tokens for item in run), run[0].segment
            ),
            run,
        )
        for run in _runs(items, _gap(node))
        if len(run) >= HOOK_STRETCH_MIN
    ]
    stretches.sort(key=lambda found: found[0].first)
    return tuple(found for found, _ in stretches), frozenset(item.position for _, run in stretches for item in run)


def _group(node_id: str, hook: str | None, run: Sequence[ClusterItem]) -> XrayLoadGroup:
    """The loads of `run` as one group, its files in the order they were first loaded; the group is named by the
    node `node_id` and its first load."""
    files: dict[str, list[float | int]] = {}
    for item in run:
        entry = files.setdefault(item.key, [item.t, 0, 0])
        entry[1] += 1
        entry[2] += item.tokens
    return XrayLoadGroup(
        f"{node_id}@{run[0].key}@{run[0].t}",
        run[0].segment,
        hook,
        run[0].t,
        run[-1].t,
        len(run),
        sum(item.tokens for item in run),
        tuple(
            XrayGroupFile(source, float(first), int(count), int(tokens))
            for source, (first, count, tokens) in files.items()
        ),
    )


def _caused_by(run: Sequence[ClusterItem], firings: Sequence[Firing]) -> Firing | None:
    """The firing the run began right after: the latest firing at or before the run's first load, when that load
    came within `LOAD_GROUP_GAP_S` seconds of it."""
    at = bisect_right([firing.t for firing in firings], run[0].t)
    if at == 0 or run[0].t - firings[at - 1].t > LOAD_GROUP_GAP_S:
        return None
    return firings[at - 1]


def hook_runs(
    loads: Sequence[LoadEvent],
    firings: Sequence[Firing],
    cuts: Sequence[float],
    start: float,
    *,
    by_id: Mapping[str, SourceEntry],
    kinds: frozenset[SourceKind],
) -> tuple[list[tuple[Firing, list[ClusterItem]]], list[ClusterItem]]:
    """A node's instruction loads (`loads` of a source of one of `kinds`) in runs, each run with the firing it began
    right after, and the loads in no such run. A run is loads each at most `LOAD_GROUP_GAP_S` seconds after the one
    before, whatever files, in one segment of the node's context (`cuts`, the node starting at `start`); a run of two
    or more loads that began right after a firing that blocked or added text is that firing's. Each item's
    `position` is the load's place in `loads`."""
    items = [
        ClusterItem(load.source, load.t, load.tokens_est or 0, number, load_segment(cuts, start, load))
        for number, load in enumerate(loads)
        if load.t is not None and (entry := by_id.get(load.source)) is not None and entry.kind in kinds
    ]
    by_position = {item.position: item for item in items}
    hooked: list[tuple[Firing, list[ClusterItem]]] = []
    rest: list[ClusterItem] = []
    for run in _runs([item._replace(key="") for item in items], LOAD_GROUP_GAP_S):
        firing = _caused_by(run, firings) if len(run) >= HOOK_STRETCH_MIN else None
        members = [by_position[item.position] for item in run]
        if firing is None:
            rest.extend(members)
        else:
            hooked.append((firing, members))
    return hooked, rest


def restart_reloads(
    loads: Sequence[LoadEvent],
    firings: Sequence[Firing],
    cuts: Sequence[float],
    start: float,
    *,
    by_id: Mapping[str, SourceEntry],
    kinds: frozenset[SourceKind],
) -> tuple[frozenset[str], ...]:
    """For each compaction (`cuts`, in time order), the sources loaded by the runs of `hook_runs` that a SessionStart
    firing of its restart, at most `RESTART_S` seconds from it, began."""
    back: list[set[str]] = [set() for _ in cuts]
    for firing, run in hook_runs(loads, firings, cuts, start, by_id=by_id, kinds=kinds)[0]:
        if firing.event != "SessionStart":
            continue
        at = next((number for number, cut in enumerate(cuts) if abs(firing.t - cut) <= RESTART_S), None)
        if at is not None:
            back[at].update(item.key for item in run)
    return tuple(frozenset(found) for found in back)


def load_groups(
    node: ProducedNode, by_id: Mapping[str, SourceEntry], kinds: frozenset[SourceKind]
) -> tuple[tuple[XrayLoadGroup, ...], frozenset[int]]:
    """The node's instruction loads that came close together, as groups, and the positions in `node.spine.loads` of
    the loads that went into a group: each run `hook_runs` gives a firing is that hook's group; of the rest, a file
    loaded two or more times in a run is a group of its own."""
    hooked, rest = hook_runs(
        node.spine.loads, node.spine.firings, cuts_of(node.spine.compactions), node.start, by_id=by_id, kinds=kinds
    )
    found: list[tuple[XrayLoadGroup, Sequence[ClusterItem]]] = [
        (_group(node.id, firing.hook, run), run) for firing, run in hooked
    ]
    stacks = _runs(rest, LOAD_GROUP_GAP_S)
    found.extend((_group(node.id, None, run), run) for run in stacks if len(run) >= HOOK_STRETCH_MIN)
    found.sort(key=lambda pair: pair[0].first)
    return tuple(group for group, _ in found), frozenset(item.position for _, run in found for item in run)


def failure_runs(calls: Sequence[ProducedCall]) -> tuple[XrayFailureRun, ...]:
    """The runs of three or more shell calls in a row that all failed with one command; calls of other categories
    between them do not break a run."""
    found: list[XrayFailureRun] = []
    run: list[ProducedCall] = []

    def close() -> None:
        if len(run) >= FAILURE_RUN_MIN:
            found.append(XrayFailureRun(run[0].t, run[-1].t, len(run), run[0].use_id))
        run.clear()

    for call in sorted(calls, key=lambda item: item.t):
        if call.category != "run":
            continue
        if not call.failed or call.fingerprint is None:
            close()
        elif run and run[0].fingerprint != call.fingerprint:
            close()
            run.append(call)
        else:
            run.append(call)
    close()
    return tuple(found)


def breaks(activity: Sequence[float]) -> tuple[XrayBreak, ...]:
    """The stretches of at least `BREAK_S` seconds in which the node held no record, from every time it held one
    (`activity`)."""
    times = sorted(activity)
    return tuple(XrayBreak(before, after) for before, after in pairwise(times) if after - before >= BREAK_S)


def _held_tokens(source: str, loads: Sequence[LoadEvent], by_id: Mapping[str, SourceEntry]) -> int | None:
    """What the parent held of `source`: the sum of its loads before the launch for a hook, which fires over and over,
    else the source's size."""
    entry = by_id.get(source)
    if entry is None:
        return None
    if entry.kind != "hook":
        return entry.tokens_est
    return sum(load.tokens_est or 0 for load in loads if load.source == source)


def _conversation_at(composition: XrayComposition, until: float) -> int | None:
    """The estimated tokens of a node's conversation and tool results (its `composition`) at its last reply by
    `until`; None when it had not replied."""
    index = composition.reply_at(until)
    if index is None:
        return None
    parts = composition.replies[index].parts
    return sum(parts[COMPOSITION_KEYS.index(key)] for key in SPOKEN_KEYS)


def withheld(
    parent: ProducedNode, child: ProducedSpine, out_t: float, by_id: Mapping[str, SourceEntry]
) -> XrayWithheld:
    """What the parent had at the launch of the node whose spine is `child` that it never had, and the parent's
    context then."""
    child_had = set(had_sources(child))
    before = [load for load in parent.spine.loads if load.t is None or load.t <= out_t]
    missing = [source for source in dict.fromkeys(load.source for load in before) if source not in child_had]
    return XrayWithheld(
        tuple(XrayWithheldSource(source, _held_tokens(source, before, by_id)) for source in missing),
        _conversation_at(parent.detail.usage.composition, out_t),
    )


def child_sources(children: Sequence[str], had: dict[str, list[str]]) -> dict[str, int]:
    """For each source at least one of `children` had, how many of them had it."""
    counts: dict[str, int] = {}
    for child in children:
        for source in had.get(child, ()):
            counts[source] = counts.get(source, 0) + 1
    return counts
