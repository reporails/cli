"""Ruleset-map building and agent-filter resolution for one scan.

``map_instruction_files`` consults the whole-map cache first, resolves the daemon, and
falls back to in-process mapping; ``resolve_agent_filters`` narrows the detected agents to
the effective set the run's exclusions leave; ``apply_generic_scan`` folds ``@``-import-reached
files into the scored set; ``discover_scope`` runs the agent detection, filter resolution and
file discovery of one scan as a single pass that reads each directory once. Display concerns
(spinner, stderr) stay with the caller via the optional ``progress`` callback.
"""

from __future__ import annotations

import dataclasses
import logging
import threading
from collections.abc import Callable, Iterable
from pathlib import Path

from reporails_cli.core.classify import classify_files, load_file_types
from reporails_cli.core.classify.generic_type import (
    GENERIC_TYPE_NAME,
    STANDALONE_TYPE_NAME,
    classify_named_unlisted,
    named_classes,
)
from reporails_cli.core.discovery.agents import (
    detect_agents,
    detect_single_agent,
    filter_agents_by_exclusions,
    filter_agents_by_id,
    get_all_scannable_files,
    get_known_agents,
    partition_by_native_owner,
    resolve_agent,
)
from reporails_cli.core.discovery.exclusions import (
    leaves_out,
    load_run_exclusions,
    no_exclusions,
    record_patterns,
    with_named,
)
from reporails_cli.core.discovery.walk import is_markdown_file, safe_resolve, shared_dir_listings
from reporails_cli.core.mapper.daemon import is_daemon_running, retire_daemon
from reporails_cli.core.mapper.daemon_client import (
    DaemonStatus,
    ensure_daemon,
    map_ruleset_via_daemon,
    ping,
    runs_older_code,
    serves_this_code,
)
from reporails_cli.core.mapper.full_map_cache import FullMapCache, compute_identity
from reporails_cli.core.mapper.inspect import activation_code
from reporails_cli.core.mapper.models import Models
from reporails_cli.core.mapper.reach import record_reach
from reporails_cli.core.mapper.skills import record_skills
from reporails_cli.core.pipeline.agent_listing import claimed_by_other, is_listed_file, kind_of, listing_agent
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.http_get import HttpGet
from reporails_cli.core.platform.dto.discovery import DetectedAgent, RunExclusions
from reporails_cli.core.platform.dto.pipeline import NO_NAMED_PATHS, MapStamp, NamedPaths, ScopeDiscovery
from reporails_cli.core.platform.dto.ports import DaemonTransport
from reporails_cli.core.platform.dto.ruleset import FileRecord, RulesetMap
from reporails_cli.core.platform.observability.log_levels import quiet_loggers
from reporails_cli.core.platform.utils.utils import path_key

logger = logging.getLogger(__name__)


def discover_scope(
    run: RunContext,
    target: Path,
    agent: str,
    exclude_dirs: list[str] | None,
    exclude_files: list[str] | None = None,
    *,
    scan_files: bool = True,
    named: NamedPaths = NO_NAMED_PATHS,
    narrowed: bool = False,
) -> ScopeDiscovery:
    """Detect the agents at ``target``, resolve the effective agent and its agent set after the
    exclusions, and (unless ``scan_files`` is false) list the files a whole-project scan covers.

    The directory listing is shared across the many file-name walks of the pass. ``exclude_dirs`` and
    ``exclude_files`` are the command-line patterns; the project's config joins them. ``named`` holds
    paths the user named, which stay in the run whatever is excluded; the exclusions carry the class of
    each named markdown file no agent lists. The named paths a capability target lists are never
    `standalone`. With ``narrowed`` (the run covers
    only the named paths) the Excluded record drops every pattern a named path matches; otherwise it
    keeps every pattern the user set. A pass that lists no files records nothing.
    """

    exclusions = with_named(
        load_run_exclusions(run.project_config(target), target, exclude_dirs, exclude_files), named.files
    )
    detected, resolved, files = _scan(run, target, agent, exclusions, scan_files, named.files)
    exclusions = _with_named_classes(
        run, target, exclusions, named, lambda: _loaded_types(run, target, files, resolved[3])
    )
    excluded = record_patterns(exclusions, narrowed=narrowed) if scan_files else ((), ())
    return ScopeDiscovery(detected, *resolved, files, excluded, exclusions)


def _scan(
    run: RunContext, target: Path, agent: str, exclusions: RunExclusions, scan_files: bool, named: Iterable[Path]
) -> tuple[list[DetectedAgent], tuple[str, bool, bool, list[DetectedAgent]], list[Path]]:
    """Detect agents, resolve the effective agent and its filtered agents, and list the files under one dir cache."""

    with shared_dir_listings():
        detected = detect_agents(run, target)
        resolved = resolve_agent_filters(run, agent, detected, target, exclusions, named)
        files = get_all_scannable_files(run, target, agents=resolved[3]) if scan_files else []
    return detected, resolved, files


def _with_named_classes(
    run: RunContext,
    target: Path,
    exclusions: RunExclusions,
    named: NamedPaths,
    loaded: Callable[[], dict[Path, str]],
) -> RunExclusions:
    """`exclusions` holding the class of each of the `named` markdown files no known agent lists."""

    unlisted = classify_named_unlisted(
        named.files,
        loaded,
        target,
        listed=lambda path: is_listed_file(run, path, target),
        listing=frozenset(safe_resolve(p) for p in named.listing),
        exclusions=exclusions,
        git_ignored=run.git_ignored,
    )
    return dataclasses.replace(exclusions, unlisted=unlisted) if unlisted else exclusions


def _loaded_types(run: RunContext, target: Path, files: list[Path], agents: list[DetectedAgent]) -> dict[Path, str]:
    """The markdown files an `@path` import can start from: the files a whole-project scan lists (`files`, else a
    scan of `agents`) that a run agent whose config honours `@path` imports lists, each with the file type that
    agent's file types give it."""

    importing = [a.agent_type.id for a in agents if run.rules().config(a.agent_type.id).at_path_imports.value == "yes"]
    if not importing:
        return {}
    with shared_dir_listings():
        scanned = [f for f in files or get_all_scannable_files(run, target, agents=agents) if is_markdown_file(f)]
        types: dict[Path, str] = {}
        for agent in importing:
            declared = load_file_types(run.rules().file_type_documents(agent), agent, config=run.project_config(target))
            for cf in classify_files(target, scanned, declared, run):
                types.setdefault(cf.path, cf.file_type)
    return types


def resolve_agent_filters(
    run: RunContext,
    agent: str,
    all_detected: list[DetectedAgent],
    target: Path,
    exclusions: RunExclusions | None,
    named_as_given: Iterable[Path],
) -> tuple[str, bool, bool, list[DetectedAgent]]:
    """Resolve agent selection and filter detected agents. Returns ``(agent, assumed, mixed, filtered)``.
    ``named_as_given`` holds the named files as the user wrote them: a link in a user-level agent folder is
    placed with the agent that lists it under that name.

    ``filtered`` is the DISCOVERY scope, not a rule-selection narrowing: an explicit
    ``agent`` narrows it to that one agent's own files (unchanged, existing behavior).
    Auto-detect never narrows it -- it is every detected agent's own files, the generic
    agent's (`AGENTS.md`, `.agents/`) beside the named agents', regardless of how many stay
    distinctive, so a cross-read-only agent losing distinctiveness never drops a file
    discovery reached. The files ``exclusions`` leaves out are dropped, except the files it names.
    Callers route each file to the right ruleset via
    ``core.discovery.agents.partition_by_native_owner`` (the DISTINCTIVE agent that
    natively owns a file, or the core rule set when none does), not via ``filtered``.
    """

    explicit = bool(agent)
    agent, assumed, mixed = resolve_agent(agent, all_detected, target)
    effective = agent if agent else "generic"
    if explicit:
        filtered = filter_agents_by_id(all_detected, effective)
        if not filtered:
            named_run = exclusions is not None and bool(exclusions.named)
            found = detect_single_agent(run, target, effective, config_only=named_run)
            filtered = [found] if found is not None else []
    else:
        filtered = list(all_detected)
    exclusions = exclusions or no_exclusions(target)
    filtered = filter_agents_by_exclusions(filtered, exclusions)
    return (
        effective,
        assumed,
        mixed,
        _place_named(
            run,
            filtered,
            all_detected,
            exclusions,
            {safe_resolve(p): p for p in named_as_given},
            effective_agent=effective,
            target=target,
            explicit=explicit,
        ),
    )


def _place_named(
    run: RunContext,
    filtered: list[DetectedAgent],
    detected: list[DetectedAgent],
    exclusions: RunExclusions,
    as_given: dict[Path, Path],
    *,
    effective_agent: str,
    target: Path,
    explicit: bool,
) -> list[DetectedAgent]:
    """`filtered` plus the named files no directory walk listed: a user pattern leaves them out, or no agent loads them.

    Such a file (its folder pruned from the detection walk by a configured folder) goes to the
    agent that listed it in ``detected``, else to the effective agent under the list its file type
    maps to. With an explicit agent, a file another agent lists is not placed, nor is an unlisted
    file only another agent's file types classify: those files are not part of the run. A named
    file that is not markdown and no user pattern matches is not added. Lists are copied before they grow.
    """

    wanted = _unlisted_named(filtered, exclusions)
    if not wanted:
        return filtered
    listed = _by_resolved_path(detected)
    out = [
        DetectedAgent(
            a.agent_type, list(a.instruction_files), list(a.config_files), list(a.rule_files), a.detected_directories
        )
        for a in filtered
    ]
    for path in wanted:
        found = listed.get(path)
        if found is None:
            kind = kind_of(run, path, effective_agent, target)
            if kind is None and explicit and claimed_by_other(run, path, effective_agent, target):
                continue
            if kind is None and not explicit:
                # No agent of the run classifies it: it goes to the known agent that lists it.
                effective_owner = (
                    listing_agent(run, as_given.get(path, path), get_known_agents(run), target) or effective_agent
                )
                kind = kind_of(run, as_given.get(path, path), effective_owner, target)
            else:
                effective_owner = effective_agent
            found = (effective_owner, kind or "instruction_files", path)
        owner, kind, listed_path = found
        if explicit and owner != effective_agent:
            continue
        _append_file(run, out, owner, kind, listed_path)
    return out


def _unlisted_named(filtered: list[DetectedAgent], exclusions: RunExclusions) -> list[Path]:
    """The named paths `filtered` does not hold: those a user pattern matches, and the markdown files."""

    if not exclusions.named:
        return []
    bare = dataclasses.replace(exclusions, named=frozenset())
    held = set(_by_resolved_path(filtered))
    return sorted(p for p in exclusions.named if p not in held and (is_markdown_file(p) or leaves_out(bare, p)))


def _append_file(run: RunContext, agents: list[DetectedAgent], owner: str, kind: str, path: Path) -> None:
    """Add `path` to the `kind` list of the agent `owner`, adding that agent when it is absent."""

    holder = next((a for a in agents if a.agent_type.id == owner), None)
    known = get_known_agents(run)
    if holder is None and owner in known:
        holder = DetectedAgent(known[owner])
        agents.append(holder)
    if holder is not None:
        getattr(holder, kind).append(path)


def _by_resolved_path(agents: list[DetectedAgent]) -> dict[Path, tuple[str, str, Path]]:
    """Each file the agents list, keyed by its resolved path: `(agent id, list name, path as listed)`."""

    return {safe_resolve(f): (a.agent_type.id, k, f) for a in agents for k in _KINDS for f in getattr(a, k)}


_KINDS = ("instruction_files", "rule_files", "config_files")


def apply_generic_scan(
    run: RunContext,
    target: Path,
    instruction_files: list[Path],
    agent: str,
    *,
    generic_scanning: bool,
    targeted: bool,
    exclusions: RunExclusions | None = None,
) -> tuple[list[Path], dict[str, str]]:
    """Fold ``@``-import-reached (generic) files into the scored set; classify all generic-scanned files.

    A ``targeted`` run (it covers named files) classifies the ``@``-imported files whether or not generic scanning
    is on, so the run shows them as ``ails check .`` does; with scanning off they are not added to the scored
    set (the importing file's map reads them, as in ``check .``) and the markdown-linked files stay out.

    The link walk never reaches a file ``exclusions`` leaves out. Returns
    ``(import_extra, file_type_by_path)``:

    - ``import_extra`` -- (generic scanning on) ``@``-import-reached files (``file_type == "generic"``, eagerly
      auto-loaded) to ADD to the mapped + server-scored set so they earn an Imported quality
      score. Markdown-``referenced`` files are deliberately excluded: the harness never loads
      them, so folding them into the score would be a false signal -- they stay lint-only.
    - ``file_type_by_path`` -- normalized path -> file_type for ALL generic-scanned files
      (generic + referenced), so the display routes them to the Imported surface / Referenced
      panel.

    No-op (``([], {})``) when generic scanning is off and the run is not targeted.
    """
    anchors = run.home().anchors(target)
    named = {path_key(str(f), anchors): cf.file_type for f, cf in named_classes(instruction_files, exclusions).items()}
    if not generic_scanning and not targeted:
        return [], named

    try:
        file_types = load_file_types(run.rules().file_type_documents(agent), agent, config=run.project_config(target))
        with shared_dir_listings():
            classified = classify_files(
                target, list(instruction_files), file_types, run, generic_scanning=True, exclusions=exclusions
            )
    except (OSError, ValueError) as err:
        logger.warning("Generic scanning skipped: %s", err)
        return [], named

    ft_by_path = {
        path_key(str(cf.path), anchors): cf.file_type
        for cf in classified
        if generic_scanning or cf.file_type == GENERIC_TYPE_NAME
    }
    if not generic_scanning:
        ft_by_path = {**named, **ft_by_path}
    seen = {path_key(str(p), anchors) for p in instruction_files}
    import_extra = [
        cf.path
        for cf in classified
        if generic_scanning and cf.file_type == GENERIC_TYPE_NAME and path_key(str(cf.path), anchors) not in seen
    ]
    return import_extra, ft_by_path


def agent_file_pairs(
    instruction_files: list[Path],
    filter_agents: list[DetectedAgent],
    target: Path,
    *,
    explicit: bool,
    effective_agent: str,
) -> list[tuple[str, list[Path]]]:
    """The ``(agent_id, its own files)`` pairs that rule running iterates over.

    An explicit ``agent`` (``--agent`` / ``default_agent``) runs over the WHOLE scoped file
    set unchanged -- the caller asked for that one agent's perspective specifically.
    Auto-detect partitions the full scoped set (never narrowed) by native ownership via
    ``core.discovery.agents.partition_by_native_owner``: a file a
    currently-distinctive agent natively owns runs that agent's own rules; a file no
    distinctive agent natively owns (a shared cross-agent standard, a nested ``AGENTS.md``
    no agent's own namespace claims) runs the core rule set (``agent=""``), exactly as a
    plain single-agent project's own unclaimed files would. An ``@``-import-reached file no agent lists joins
    the first agent's pair (the core pair when no agent holds a file).
    """
    if explicit:
        return [(effective_agent, list(instruction_files))]

    owner_by_path = partition_by_native_owner(filter_agents, target)
    held = set(_by_resolved_path(filter_agents))
    pairs: dict[str, list[Path]] = {}
    reached: list[Path] = []
    for f in instruction_files:
        if safe_resolve(f) not in held:
            reached.append(f)
            continue
        # A link is owned as the file it links to when no agent lists it under its own name.
        owner = owner_by_path.get(f.as_posix()) or owner_by_path.get(safe_resolve(f).as_posix(), "generic")
        pairs.setdefault("" if owner == "generic" else owner, []).append(f)
    if reached:
        # A file no agent lists is checked in the first agent's pass, never in a pass of its own.
        host = next((agent for agent in pairs if agent), next(iter(pairs), ""))
        pairs.setdefault(host, []).extend(reached)
    return list(pairs.items())


def stamp_file_agents(files: tuple[FileRecord, ...], detected_agents: list[DetectedAgent] | None, target: Path) -> None:
    """Correct each file record's ``agent`` to the file's DISTINCTIVE native owner, or to
    ``"generic"`` when no currently-distinctive agent natively owns it.

    ``core/mapper/inspect.py``'s per-file registry match classifies every file against the
    FULL agent registry independently of which agent(s) discovery resolved for this run, and
    a marker several agents share (root ``AGENTS.md``) ties-break on registry declaration
    order rather than the project's real agent -- a Codex project with an
    ``AGENTS.md`` + ``.codex/`` marker can come back attributed to Antigravity. ``detected_agents``
    is every non-generic agent discovery detected (``resolve_agent_filters``'s ``filtered``,
    the whole-scope list, not narrowed to one agent) -- ``partition_by_native_owner`` is the
    authoritative per-file answer, so every claimed file's record ``agent`` is overwritten to
    match it, in place. A no-op when ``detected_agents`` is falsy (nothing to stamp from).
    """

    if not detected_agents:
        return
    owner_by_path = partition_by_native_owner(detected_agents, target)
    for record in files:
        owner = owner_by_path.get(record.path)
        if owner is not None:
            record.agent = owner


def _apply_run_context(run: RunContext, ruleset_map: RulesetMap, stamp: MapStamp, target: Path) -> None:
    """Record skill membership for the run's agents, stamp each file's owning agent, and give each
    `standalone` file the loading of a file nothing loads."""

    agents = [a.agent_type.id for a in stamp.agents or () if a.agent_type.id != "generic"]
    record_skills(ruleset_map.files, agents, target, run)
    record_reach(ruleset_map, target, run.expand_user)
    stamp_file_agents(ruleset_map.files, stamp.agents, target)
    for record in ruleset_map.files:
        if safe_resolve(target / record.path) not in stamp.standalone:
            continue
        record.loading = STANDALONE_TYPE_NAME
        record.scope = "global"
        record.activation = activation_code(record.loading, record.scope, record.globs, record.type)


# One map at a time in this process; a caller that waited reads the map the first one cached.
_MAP_LOCK = threading.Lock()


def map_instruction_files(
    run: RunContext,
    target: Path,
    instruction_files: list[Path],
    *,
    progress: Callable[[str], None] | None = None,
    new_daemon_run: Callable[[], RunContext] | None = None,
    stamp: MapStamp,
    daemon: DaemonTransport,
    models: Models,
) -> RulesetMap | None:
    """Map instruction files via the whole-map cache, else the daemon, else in-process.

    Checks the whole-map cache FIRST, before any daemon resolution -- a byte-identical cached
    map (file set + model + schema + segmentation identity all match) returns straight off
    disk, skipping the daemon round-trip AND the daemon-resolution
    step itself. Only on a cache miss does it resolve the daemon and map via it (with an
    in-process fallback), then stores the result. ``progress`` receives status strings (daemon
    state, "Loading tools...") so a caller can drive a spinner; it defaults to a no-op for
    headless surfaces like MCP.

    ``new_daemon_run`` lets a cache-miss fork a new daemon process: the forked child calls it for the run
    its daemon-wide values come from and again for each map request. A caller that must not fork from
    inside its own process (the MCP server, running inside a multi-threaded asyncio event loop)
    leaves it ``None``: it
    attaches to an already-running daemon when one answers a ping, else maps in-process directly --
    it never calls ``ensure_daemon`` / ``start_daemon``.

    ``stamp.agents`` is discovery's resolved per-agent file ownership (the same ``filtered``
    list ``resolve_agent_filters`` returns) -- when given, every returned file record's
    ``agent`` is corrected to match it (see ``stamp_file_agents``), regardless of whether the
    map came from cache, the daemon, or in-process, so cold, warm, daemon and this surface
    agree on attribution. Each record of a ``stamp.standalone`` file carries the ``standalone`` loading.
    """

    with _MAP_LOCK:
        emit = progress if progress is not None else (lambda _msg: None)
        mapper = run.project_config(target).mapper
        full_cache = FullMapCache(run.home().cache_dir)
        identity = compute_identity(list(instruction_files), run, root=target, segmentation=mapper.segmentation)
        cached = full_cache.get(identity)
        if cached is not None:
            _apply_run_context(run, cached, stamp, target)
            return cached

        daemon_status = _resolve_daemon(run.home().daemon_dir, daemon, emit, models.fetch, new_daemon_run)

        ruleset_map = _map_via_daemon_or_process(
            run,
            daemon,
            daemon_status,
            list(instruction_files),
            target,
            models=models,
            segmentation=mapper.segmentation,
            emit=emit,
        )
        if ruleset_map is not None:
            full_cache.put(identity, ruleset_map)  # the map as mapped; a later run with other agents decides again
            _apply_run_context(run, ruleset_map, stamp, target)
        return ruleset_map


def _resolve_daemon(
    daemon_dir: Path,
    transport: DaemonTransport,
    emit: Callable[[str], None],
    fetch: HttpGet,
    new_daemon_run: Callable[[], RunContext] | None,
) -> DaemonStatus:
    """Attach to (or, when ``new_daemon_run`` is given, start) the global mapper daemon; return its status.

    Without ``new_daemon_run`` this only ever attaches to an already-running daemon
    (a live ping) -- it never calls ``ensure_daemon``/``start_daemon``, so it cannot fork
    a child process from inside a caller (like the MCP server) that must not fork.
    """
    if new_daemon_run is None:
        try:
            pong = ping(transport, daemon_dir) if is_daemon_running(daemon_dir) else None
            attached = serves_this_code(pong)
            if pong is not None and not attached and runs_older_code(pong):
                # Left over from an older version: retire it so it does not linger; the next
                # check that may start a daemon starts this version's.
                retire_daemon(transport, daemon_dir, pong.get("pid"))
        except OSError:
            attached = False
        if not attached:
            emit("Starting Reporails...")
            return DaemonStatus.UNAVAILABLE
        return DaemonStatus.ATTACHED

    try:
        status = ensure_daemon(transport, fetch, daemon_dir, new_daemon_run, emit=emit)
    except (ImportError, OSError):
        return DaemonStatus.UNAVAILABLE

    if status == DaemonStatus.STARTED:
        emit("Reporails ready")
    elif status == DaemonStatus.STARTING:
        emit("Warming up...")
    elif status == DaemonStatus.UNAVAILABLE:
        emit("Starting Reporails...")
    return status


def _map_via_daemon_or_process(
    run: RunContext,
    transport: DaemonTransport,
    daemon_status: DaemonStatus,
    files: list[Path],
    target: Path,
    *,
    models: Models,
    segmentation: str,
    emit: Callable[[str], None],
) -> RulesetMap | None:
    """Map via the daemon when attached, else in-process with sub-logger noise quieted."""

    if daemon_status in (DaemonStatus.ATTACHED, DaemonStatus.STARTED, DaemonStatus.STARTING):
        # STARTING: the daemon's socket is up but its models are still warming. The daemon-side
        # handler blocks on `warmup_done` before serving a map (daemon._dispatch), so routing the
        # map to it waits once and loads the models once — instead of mapping in-process here (a
        # second, redundant model load) while the freshly-spawned daemon warms a copy it never
        # serves for this run. In-process stays the fallback below only when the daemon is
        # UNAVAILABLE or the round-trip returns None.
        ruleset_map: RulesetMap | None = map_ruleset_via_daemon(
            transport, run.home().daemon_dir, files, target, segmentation=segmentation, progress=emit
        )
        if ruleset_map is not None:
            return ruleset_map
        emit("Restarting Reporails...")

    emit("Loading tools...")
    return _map_in_process(run, files, target, segmentation, models, progress=emit)


def _map_in_process(
    run: RunContext,
    instruction_files: list[Path],
    root: Path,
    segmentation: str,
    models: Models,
    *,
    progress: Callable[[str], None] | None = None,
) -> RulesetMap | None:
    """Run the mapper in-process, quieting known-noisy loader logs. Returns RulesetMap or None.

    ``root`` is the project root and is REQUIRED: every file's ``loading`` / ``scope`` /
    ``globs`` / ``agent`` is derived from its path relative to it, so a root that is not the
    project root silently reclassifies nested surfaces (a `.cursor/rules/*.mdc` matched
    against its own parent directory resolves to nothing and degrades to the generic
    session-start default).

    The loader libraries' log level is lowered for the call's duration only, and restored
    afterwards; the process's stderr is never swapped, so this function's own "mapper
    unavailable" warning always reaches the real logging handler, and concurrent callers
    on other threads lose no output.

    Models load lazily on first use: when the map cache is mostly warm they are never
    loaded, so a single check stays fast.
    """

    noisy_loggers = ("sentence_transformers", "transformers", "huggingface_hub", "reporails_cli.core.mapper")
    try:
        from reporails_cli.core.mapper.pipeline import (  # pylint: disable=import-outside-toplevel  # ML runtime loads on first model use
            map_ruleset,
        )

        with quiet_loggers(noisy_loggers):
            return map_ruleset(
                run,
                list(instruction_files),
                root=root,
                cache_dir=run.home().cache_dir,
                segmentation=segmentation,
                models=models,
                progress=progress,
            )
    except (ImportError, RuntimeError) as exc:
        # The user-visible line never repeats `exc` verbatim; the full exception
        # still reaches DEBUG for a `-v`/log-file diagnosis.
        logging.getLogger(__name__).warning("In-process mapper unavailable; content checks skipped")
        logging.getLogger(__name__).debug("In-process mapper unavailable: %s", exc)
        return None
