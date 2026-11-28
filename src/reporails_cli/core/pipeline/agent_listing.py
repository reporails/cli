"""Which known agent lists a file: classifies it as one of its instruction, rule or config files."""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable
from pathlib import Path

from reporails_cli.core.classify import classify_files, load_file_types
from reporails_cli.core.discovery.agent_config import categorize_file_type
from reporails_cli.core.discovery.agents import detect_agents, get_known_agents
from reporails_cli.core.discovery.exclusions import leaves_out
from reporails_cli.core.discovery.project_root import agent_dir_names
from reporails_cli.core.discovery.walk import is_markdown_file, own_name_spellings, safe_resolve
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.discovery import DetectedAgent, RunExclusions


def claimed_by_other(run: RunContext, path: Path, agent: str, target: Path) -> bool:
    """True when the file types of a known agent other than `agent` classify `path`."""

    return is_listed_by(run, path, (other for other in get_known_agents(run) if other != agent), target)


def single_file_set(
    run: RunContext, path: Path, listed: Path, filtered: Iterable[DetectedAgent], target: Path
) -> list[Path]:
    """The files a run on the one named file `path` covers: nothing when another agent loads it, else `path`.
    When an agent of the run carries the file, the run covers the spelling that agent lists it under: `listed`
    (the spelling `listed_spelling` decided for `path`) when the agent lists it so, else the agent's own entry.

    The run (`filtered`) leaves `path` out when none of its agents carries it and a known agent lists it, under
    either spelling. A link no agent lists under its own name is covered as the file it links to, which an
    agent lists."""

    for agent in filtered:
        held = _held_spelling(agent, path, listed, target)
        if held is not None:
            return [held]
    return [] if listing_agent(run, path, get_known_agents(run), target) is not None else [path]


def loading_agent(run: RunContext, path: Path, target: Path) -> str | None:
    """The agent that loads `path` under `target`: the first agent found there whose files hold it, else the first
    known agent whose file types classify it, else None."""

    found = next((d.agent_type.id for d in detect_agents(run, target) if _holds(d, path, target)), None)
    return found if found is not None else listing_agent(run, path, get_known_agents(run), target)


def _holds(agent: DetectedAgent, path: Path, target: Path) -> bool:
    """True when `path`, or the file it links to, is an instruction, rule or config file `agent` was found with."""

    return _held_spelling(agent, path, path, target) is not None


def _held_spelling(agent: DetectedAgent, path: Path, prefer: Path, target: Path) -> Path | None:
    """The spelling `agent` lists the file `path` is, or links to, under: `prefer` when listed so, else the
    first entry that resolves to it; None when the agent does not hold it. When no entry lies under `target`,
    `prefer` keeps its own name."""

    resolved = safe_resolve(path)
    files = (*agent.instruction_files, *agent.rule_files, *agent.config_files)
    held = [f for f in files if safe_resolve(f) == resolved]
    if not held:
        return None
    if prefer in held or not any(f.is_relative_to(target) for f in held):
        return prefer
    return held[0]


def listed_spelling(run: RunContext, path: Path, target: Path) -> Path:
    """`path`, or the file it links to when only that file is listed by an agent."""

    known = get_known_agents(run)
    return path if _listing_of(run, path, known, target) is not None else safe_resolve(path)


def is_listed_file(run: RunContext, path: Path, target: Path) -> bool:
    """True when some known agent's file types classify `path` as an instruction, rule or config file under `target`."""

    return is_listed_by(run, path, get_known_agents(run), target)


def is_listed_by(run: RunContext, path: Path, agents: Iterable[str], target: Path) -> bool:
    """True when the file types of one of the `agents` (ids) classify `path` under `target`."""

    return listing_agent(run, path, agents, target) is not None


def listing_agent(run: RunContext, path: Path, agents: Iterable[str], target: Path) -> str | None:
    """The agent of `agents` (ids) whose file types classify `path`, under either of its spellings, else None.
    When several classify it, the one that declares a folder `path` sits in (`~/.claude/...` is claude's), else the
    first in the order given (the registry order)."""

    ids = tuple(agents)
    for spelling in own_name_spellings(path, with_target=True):
        listing = [agent for agent in ids if _claims(run, spelling, agent, target)]
        if listing:
            return next(
                (a for a in listing if _in_a_folder_of(agent_dir_names(run.rules().file_type_documents(a)), spelling)),
                listing[0],
            )
    return None


def _in_a_folder_of(agent_dirs: frozenset[str], path: Path) -> bool:
    """True when `path` sits in one of the dot-folders `agent_dirs` an agent declares surfaces in."""

    return any(name in path.parts for name in agent_dirs)


def _listing_of(run: RunContext, spelling: Path, agents: Iterable[str], target: Path) -> str | None:
    """The first of the `agents` (ids) whose file types classify the one `spelling` under `target`."""

    return next((agent for agent in agents if _claims(run, spelling, agent, target)), None)


def _claims(run: RunContext, path: Path, agent: str, target: Path) -> bool:
    """True when the file types of `agent` classify `path`; False when they cannot be read."""

    try:
        return _classified_kind(run, path, agent, target) is not None
    except (OSError, ValueError):
        return False


def kind_of(run: RunContext, path: Path, agent: str, target: Path) -> str | None:
    """The file list (``instruction_files``, ``rule_files`` or ``config_files``) `path`'s type maps to.

    ``None`` when the agent's file types do not classify `path`; ``instruction_files`` when they
    cannot be read.
    """

    try:
        return _classified_kind(run, path, agent, target)
    except (OSError, ValueError):
        return "instruction_files"


def _classified_kind(run: RunContext, path: Path, agent: str, target: Path) -> str | None:
    """Like `kind_of`, but raises OSError or ValueError when the agent's file types cannot be read."""

    declarations = load_file_types(run.rules().file_type_documents(agent), agent, config=run.project_config(target))
    classified = classify_files(target, [path], declarations, run)
    if not classified:
        return None
    declaration = next((d for d in declarations if d.name == classified[0].file_type), None)
    if declaration is None:
        return None
    bucket = categorize_file_type(list(declaration.patterns), dict(classified[0].properties))
    if bucket == "rule":
        return "rule_files"
    if bucket == "config":
        return "config_files"
    return "instruction_files"


def place_named(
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
    listed = by_resolved_path(detected)
    out = [
        dataclasses.replace(
            a,
            instruction_files=list(a.instruction_files),
            config_files=list(a.config_files),
            rule_files=list(a.rule_files),
        )
        for a in filtered
    ]
    for path in wanted:
        found = listed.get(path) or _placement(
            run, path, as_given.get(path, path), effective_agent=effective_agent, target=target, explicit=explicit
        )
        if found is not None and not (explicit and found[0] != effective_agent):
            moved = path not in listed and found[0] != effective_agent
            _append_file(run, out, *found, stands_for=effective_agent if moved else "")
    return out


def _placement(
    run: RunContext, path: Path, given: Path, *, effective_agent: str, target: Path, explicit: bool
) -> tuple[str, str, Path] | None:
    """`(agent id, list name, path)` for the named file `path` (written `given`) no agent lists, None when it is not
    part of the run. An unpinned file no run agent classifies goes to the known agent that lists it."""

    kind = kind_of(run, path, effective_agent, target)
    if kind is None and explicit and claimed_by_other(run, path, effective_agent, target):
        return None
    owner = effective_agent
    if kind is None and not explicit:
        owner = listing_agent(run, given, get_known_agents(run), target) or effective_agent
        kind = kind_of(run, given, owner, target)
    return owner, kind or "instruction_files", path


def _unlisted_named(filtered: list[DetectedAgent], exclusions: RunExclusions) -> list[Path]:
    """The named paths `filtered` does not hold: those a user pattern matches, and the markdown files."""

    if not exclusions.named:
        return []
    bare = dataclasses.replace(exclusions, named=frozenset())
    held = set(by_resolved_path(filtered))
    return sorted(p for p in exclusions.named if p not in held and (is_markdown_file(p) or leaves_out(bare, p)))


def _append_file(
    run: RunContext, agents: list[DetectedAgent], owner: str, kind: str, path: Path, *, stands_for: str
) -> None:
    """Add `path` to the `kind` list of the agent `owner`, adding that agent when it is absent: as held for the
    named files alone, on behalf of the run's agent `stands_for`, when that is set."""

    holder = next((a for a in agents if a.agent_type.id == owner), None)
    known = get_known_agents(run)
    if holder is None and owner in known:
        holder = DetectedAgent(known[owner], stands_for=stands_for)
        agents.append(holder)
    if holder is not None:
        getattr(holder, kind).append(path)


def by_resolved_path(agents: list[DetectedAgent]) -> dict[Path, tuple[str, str, Path]]:
    """Each file the agents list, keyed by its resolved path: `(agent id, list name, path as listed)`."""

    return {safe_resolve(f): (a.agent_type.id, k, f) for a in agents for k in _KINDS for f in getattr(a, k)}


_KINDS = ("instruction_files", "rule_files", "config_files")
