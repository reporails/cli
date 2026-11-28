"""Capability path resolver — reverse lookup from (agent, capability, name) to path.

Per-capability targeting (`ails check skills:backlog`) needs the inverse of
file classification: given a capability keyword from the agent's
``file_types:`` config and an optional name, resolve to the canonical file
path(s) under the project.

The capability vocabulary is whatever the detected agent's
``framework/rules/<agent>/config.yml`` declares — no Claude-specific labels
in this module.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

from reporails_cli.core.classify import classify_files, load_file_types, location_matches_mode
from reporails_cli.core.discovery.agent_discovery import MEMORY_SURFACES, discover_from_config
from reporails_cli.core.discovery.agents import detect_agents
from reporails_cli.core.discovery.exclusions import leaves_out, no_exclusions
from reporails_cli.core.discovery.memory_locator import memory_entries_for_agent
from reporails_cli.core.discovery.plugin_roots import expand_plugin_patterns
from reporails_cli.core.discovery.read_gates import apply_read_gate
from reporails_cli.core.discovery.walk import Pruner, safe_resolve, walk_glob_matches
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonValue
from reporails_cli.core.platform.dto.discovery import RunExclusions
from reporails_cli.core.platform.dto.models import FileTypeDeclaration
from reporails_cli.core.platform.dto.results import ProjectConfig
from reporails_cli.core.platform.utils.utils import is_rooted_pattern


def available_capabilities(
    documents: Iterable[Mapping[str, JsonValue]], agent: str, config: ProjectConfig | None
) -> list[str]:
    """Return capability names the given agent declares in its config.yml `documents`, with the project's `config`
    applied."""
    return [decl.name for decl in load_file_types(documents, agent, config=config)]


def canonicalize_capability(run: RunContext, arg: str, agent: str, config: ProjectConfig | None) -> str | None:
    """Map a user-facing capability keyword to the agent's config key, or None.

    A config key the agent declares maps to itself; a word a user may type for it (`skill`,
    `agent`) maps to the config key it names. For fold-source aliases (`memories`, `memory`),
    returns the alias itself when any member of the fold tuple is declared by the agent — the
    listing path walks the fold tuple.

    Virtual capabilities (`referenced` / `references`) are synthesized by
    the classifier and don't appear in any agent config; they canonicalize
    to the singular `referenced` regardless of agent.
    """
    if not arg:
        return None
    vocab = run.capabilities().vocabulary()
    if arg in vocab.virtual:
        return "referenced"
    decls = available_capabilities(run.rules().file_type_documents(agent), agent, config)
    if arg in decls:
        return arg
    fold = vocab.fold.get(arg)
    if fold and any(f in decls for f in fold):
        return arg
    key = vocab.input_forms.get(arg)
    if key and key in decls:
        return key
    return None


class TargetError(ValueError):
    """A target token that names no file for the agent.

    `reason` is `undeclared` (the agent declares no such capability; `available` lists the ones
    it does) or `unnamed` (no instance of the capability carries that name; `available` lists
    the instances it has).
    """

    def __init__(
        self,
        reason: str,
        capability: str,
        agent: str,
        project_root: Path,
        *,
        name: str = "",
        available: tuple[str, ...] = (),
    ) -> None:
        self.reason = reason
        self.capability = capability
        self.agent = agent
        self.project_root = project_root
        self.name = name
        self.available = available
        super().__init__(self.message())

    def message(self) -> str:
        """The plain-text explanation."""
        if self.reason == "undeclared":
            return (
                f"capability {self.capability} is not declared for agent {self.agent}. "
                f"Available: {', '.join(self.available) or '(none)'}"
            )
        return f"no {self.capability} named {self.name} for agent {self.agent} under {self.project_root}."


def looks_like_windows_path(token: str) -> bool:
    """True for a Windows drive-letter path (`C:\\...`, `C:/...`, `C:`) so it isn't read as `capability:name`."""
    return len(token) >= 2 and token[0].isalpha() and token[1] == ":" and (len(token) == 2 or token[2] in ("\\", "/"))


def classify_target_token(
    run: RunContext, token: str, agent: str, project_root: Path, base: Path | None = None
) -> tuple[str, tuple[str, str] | Path]:
    """Classify one target token as a capability spec or a path.

    Returns ("capability", (cap, name)), ("capability", (cap, "")), or ("path", Path).
    A bare capability noun (`skills`) targets every instance; `capability:name`
    (`skills:backlog`) targets one; `@capability` forces the capability reading. Tokens
    are canonicalized through the agent vocabulary, so a typed word (`skill:backlog`)
    reads as its config key. A leading drive letter (`C:\\...`) routes to path, not
    capability. The explicit `file:<path>` scheme forces path interpretation — the
    inverse of `capability:name` — so a path that shares a name with a capability still
    scans as a file. A relative path resolves against `base` (the working directory when
    None).
    """

    def _path(raw: str) -> Path:
        p = Path(raw)
        full = p if p.is_absolute() or base is None else base / p
        # A linked file keeps its own path; the run's project root decides whether it is read there or at its target.
        return Path(os.path.abspath(full)) if full.is_file() and full.is_symlink() else safe_resolve(full)

    config = run.project_config(project_root)
    if token.startswith("file:"):
        return "path", _path(token[len("file:") :])
    if token.startswith("@"):
        cap = token[1:]
        canonical = canonicalize_capability(run, cap, agent, config) if agent else None
        return "capability", (canonical if canonical is not None else cap, "")
    if ":" in token and not looks_like_windows_path(token):
        cap, name = token.split(":", 1)
        canonical = canonicalize_capability(run, cap, agent, config) if agent else None
        return "capability", (canonical if canonical is not None else cap, name)
    if agent and is_capability_keyword(run, token, agent, config):
        canonical = canonicalize_capability(run, token, agent, config)
        if canonical is not None:
            return "capability", (canonical, "")
    return "path", _path(token)


def folder_shadowed_by_capability(token: str, kind: str, base: Path | None = None) -> bool:
    """True when `token` was read as a capability yet is a bare word that also names an existing folder
    (read against `base`, the working folder when None)."""
    if kind != "capability" or token.startswith(("@", "file:")) or ":" in token:
        return False
    return safe_resolve(Path(token) if base is None else base / token).is_dir()


def sniff_agent(run: RunContext, agent: str, project_root: Path) -> str:
    """The agent whose vocabulary reads target tokens: `agent` when given, else the project's
    configured default agent, else the first agent detected under `project_root` (`""` when
    none is)."""
    if agent:
        return agent
    default_agent = run.project_config(project_root).default_agent
    if default_agent:
        return default_agent
    for det in detect_agents(run, project_root):
        return det.agent_type.id
    return ""


def capability_declared(run: RunContext, capability: str, agent: str, config: ProjectConfig) -> bool:
    """True when `capability` is declared (config) or virtual (synthesized) for the agent.

    Virtual capabilities — `referenced` — are agent-agnostic; they're
    synthesized by the classifier rather than declared in any agent config.
    """
    vocab = run.capabilities().vocabulary()
    if capability in vocab.virtual:
        return True
    decls = available_capabilities(run.rules().file_type_documents(agent), agent, config)
    if capability in decls:
        return True
    fold = vocab.fold.get(capability)
    return bool(fold and any(f in decls for f in fold))


def is_capability_keyword(run: RunContext, arg: str, agent: str, config: ProjectConfig | None) -> bool:
    """Sniff helper: does `arg` match a capability name for `agent`?

    Accepts singular (`skill`) or plural (`skills`) forms. Used by
    `ails check` to decide whether the first positional argument is a
    capability keyword (route to focus / listing) or a filesystem path
    (existing behavior).
    """
    if not arg or "/" in arg or arg.startswith("."):
        return False
    return canonicalize_capability(run, arg, agent, config) is not None


def list_capability_targets(
    run: RunContext,
    agent: str,
    capability: str,
    project_root: Path,
    exclusions: RunExclusions,
) -> list[Path]:
    """Enumerate files matching `capability` for `agent` under `project_root`.

    Globs the project-scope patterns from the agent's ``file_types:``
    declaration, leaving out what `exclusions` leaves out. Returns absolute paths. Returns an empty list when
    the agent has no `capability` declared.

    Fold-source aliases (``main``, ``memories``, ``memory``) union the
    enumeration of every member declared by the agent. Memory file_types
    whose patterns target ``~/.claude/...`` delegate to
    `memory_locator.memory_entries_for_agent` so user-scope entries
    surface in the listing.
    """
    if capability == "referenced":
        return _list_referenced_targets(run, agent, project_root, exclusions)

    out: list[Path] = []
    seen: set[Path] = set()
    config = run.project_config(project_root)
    for ft_name in _resolve_fold(run, agent, capability, config):
        decl = _find_declaration(run.rules().file_type_documents(agent), agent, ft_name, config)
        if decl is None:
            continue
        if _is_user_scope_memory(ft_name, decl.patterns):
            paths = _user_scope_memory_paths(run, agent, project_root, exclusions)
            paths = [p for p in paths if not leaves_out(exclusions, p)]
        else:
            paths = _glob_patterns(decl.patterns, project_root, exclusions, decl=decl)
            paths = [p for p in paths if not leaves_out(exclusions, p)]
            # A file the agent reads only under a condition is its target only then.
            paths = apply_read_gate(run, agent, ft_name, paths, project_root)
        for path in paths:
            resolved = safe_resolve(path)
            if resolved in seen:
                continue
            seen.add(resolved)
            out.append(path)
    return out


def _list_referenced_targets(run: RunContext, agent: str, project_root: Path, exclusions: RunExclusions) -> list[Path]:
    """Enumerate `[text](path)`-reached files via classifier output.

    Runs link-walker discovery (`generic_scanning: true`) against the
    detected agent's surfaces and returns paths whose synthesized
    `file_type == "referenced"`. Requires `generic_scanning` to be enabled
    in the project — if disabled, returns an empty list (classifier won't
    walk).
    """
    discovered = discover_from_config(run, project_root, agent, exclusions=exclusions)
    if discovered is None:
        return []
    instruction_files = [f for f in discovered[0] if not leaves_out(exclusions, f)]
    file_types = load_file_types(run.rules().file_type_documents(agent), agent, config=run.project_config(project_root))
    classified = classify_files(
        project_root,
        instruction_files,
        file_types,
        run,
        generic_scanning=True,
        exclusions=exclusions,
    )
    return [cf.path for cf in classified if cf.file_type == "referenced"]


def _resolve_fold(run: RunContext, agent: str, capability: str, config: ProjectConfig) -> tuple[str, ...]:
    """Return the fold tuple for `capability`, restricted to declared types."""
    decls = available_capabilities(run.rules().file_type_documents(agent), agent, config)
    fold = run.capabilities().vocabulary().fold.get(capability)
    if fold is None:
        return (capability,) if capability in decls else ()
    return tuple(f for f in fold if f in decls)


def _is_user_scope_memory(ft_name: str, patterns: tuple[str, ...]) -> bool:
    """True when the declared file_type names a user-scope memory directory.

    The capability-listing path can't reach `~/.claude/projects/*/memory/`
    via the project file walk because the pattern is absolute
    once expanded. `memory_locator` already knows how to walk the
    per-project memory directory — delegate when the file_type name is
    `memory` or `subagent_memory` AND any pattern starts with `~/`.
    """
    if ft_name not in MEMORY_SURFACES:
        return False
    return any(p.startswith("~/") for p in patterns)


def _user_scope_memory_paths(run: RunContext, agent: str, project_root: Path, exclusions: RunExclusions) -> list[Path]:
    """Resolve user-scope memory entries via memory_locator, not entering the folders `exclusions` skips."""
    return [entry.path for entry in memory_entries_for_agent(run, agent, project_root, exclusions)]


def resolve_capability(
    run: RunContext,
    agent: str,
    capability: str,
    name: str,
    project_root: Path,
) -> Path | None:
    """Resolve `(agent, capability, name)` to a canonical file path.

    Lists all targets for the capability, then filters by `name` using a
    capability-aware extractor:

    - `skills` / `nested_context` / `child_instruction`: parent directory name
      (e.g. `.claude/skills/backlog/SKILL.md` → `backlog`).
    - `rules` / `agents` / `commands` / `config`: file stem
      (`.claude/rules/git.md` → `git`).
    - `memory` / `memories`: file stem (memory entry filename minus `.md`).
    - `main` / `override`: filename match against `name` (rarely used
      with an explicit name).

    A named instance resolves whatever the user excludes. Returns the first match, or None when no
    candidate matches.
    """
    candidates = list_capability_targets(run, agent, capability, project_root, no_exclusions(project_root))
    extractor = _name_extractor_for(capability)
    for candidate in candidates:
        if extractor(candidate) == name:
            return candidate
    return None


def _find_declaration(
    documents: Iterable[Mapping[str, JsonValue]],
    agent: str,
    capability: str,
    config: ProjectConfig,
) -> FileTypeDeclaration | None:
    for decl in load_file_types(documents, agent, config=config):
        if decl.name == capability:
            return decl
    return None


def _glob_patterns(
    patterns: tuple[str, ...],
    project_root: Path,
    skip: Pruner,
    decl: FileTypeDeclaration | None = None,
) -> list[Path]:
    """Expand glob patterns under project_root. Skips user/managed-scope patterns.

    The `FileTypeDeclaration.patterns` tuple comes from `_extract_patterns`
    in `core/discovery/agents.py`, which collects project + user + managed
    scope patterns. For per-capability targeting we only want files inside
    the project tree — drop patterns that start with `~/`, an absolute
    path outside `project_root`, or `/etc/`-style managed locations.

    `skip` prunes folders — a walk does not enter a folder it prunes, so no file
    below one is matched.

    `decl` carries the file_type semantics — when provided, files matched
    via a loose-leaf pattern (`**/X.md` or bare `X.md`) are filtered by the
    declaration's `scope` + `loading` properties (global+session_start →
    cwd-level only; nested → descendants only), mirroring `classify_files`
    so `ails check main` and `ails check child_instruction` partition
    shared `**/CLAUDE.md` matches the same way the classifier does.

    Symlink handling: paths are kept in their pre-resolve form so a project
    symlink (e.g. `.claude/` linked to a directory elsewhere) surfaces files
    under the project's path even though the underlying inode is
    elsewhere. Duplicate physical files (same inode reached via multiple
    symlinks) are deduped via the resolved path.
    """
    # A plugin component pattern resolves against each plugin root under the project.
    expanded = [
        pattern
        for pattern in expand_plugin_patterns(list(patterns), project_root, skip)
        if not is_rooted_pattern(pattern)
    ]
    if not expanded:
        return []
    seen_resolved: set[Path] = set()
    out: list[Path] = []
    for pattern in expanded:
        for path in sorted(walk_glob_matches(project_root, pattern, skip)):
            if decl is not None and not location_matches_mode(path, decl.properties, {project_root}, pattern):
                continue
            resolved = safe_resolve(path)
            if resolved in seen_resolved:
                continue
            seen_resolved.add(resolved)
            out.append(path)
    return out


def _name_extractor_for(capability: str) -> Callable[[Path], str]:
    """Return a function path → name appropriate for the capability shape."""
    parent_dir_caps = {"skills", "nested_context", "child_instruction"}
    if capability in parent_dir_caps:
        return _parent_dir_name
    return _file_stem


def _parent_dir_name(path: Path) -> str:
    return path.parent.name


def _file_stem(path: Path) -> str:
    return path.stem
