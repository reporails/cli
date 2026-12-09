"""Filesystem feature detection for capability gates.

Populates DetectedFeatures by inspecting the project layout: instruction
files, path-scoped rules, skills, sub-agents, hooks and memory.
"""

from __future__ import annotations

import logging
from pathlib import Path

from reporails_cli.core.discovery.agent_config import extract_patterns, load_config_file_types
from reporails_cli.core.discovery.agent_discovery import (
    MEMORY_SURFACES,
    claude_project_dir,
    glob_file_type_patterns,
)
from reporails_cli.core.discovery.agents import detect_agents, get_all_instruction_files
from reporails_cli.core.discovery.exclusions import leaves_out, load_run_exclusions
from reporails_cli.core.discovery.plugin_roots import expand_plugin_patterns
from reporails_cli.core.discovery.walk import has_entries, is_under, safe_resolve
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonObject
from reporails_cli.core.platform.dto.discovery import DetectedAgent, RunExclusions, SurfaceScan
from reporails_cli.core.platform.dto.hooks import HookConfig
from reporails_cli.core.platform.dto.results import DetectedFeatures, HookEntry, ProjectConfig
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.core.platform.policy.matching import extract_properties
from reporails_cli.core.platform.utils.hook_config import hook_sites, read_hook_config
from reporails_cli.core.platform.utils.utils import is_rooted_pattern, matches_any_glob, path_key, under_anchors

logger = logging.getLogger(__name__)


def _detect_path_scoped_rules(
    run: RunContext, target: Path, resolved_agents: list[DetectedAgent], scan: SurfaceScan
) -> bool:
    """L3 capability — path-scoped rules.

    For an agent whose own config.yml declares a `scope: path_scoped` type
    (Claude, Cursor, Copilot), `rule_files` is already scoped to it
    (agent_discovery.py's `categorize_file_type`) — Copilot's `applyTo`
    instructions and Cursor's `.mdc` rules land here exactly like Claude's
    `.claude/rules/*.md`. An agent with no `path_scoped` type (Codex,
    Antigravity — they scope instructions per directory through a nested
    on-demand instruction type instead) gets L3 credit from a real instance of
    that type actually present below the project root.
    """
    for detected in resolved_agents:
        agent_id = detected.stands_for or detected.agent_type.id
        if _agent_declares_path_scoped(load_config_file_types(run.rules().file_type_documents(agent_id))):
            if detected.rule_files and not detected.stands_for:
                return True
        elif _agent_nested_instruction_files(run, target, agent_id, scan):
            return True
    return False


def detect_features_filesystem(
    run: RunContext,
    target: Path,
    agents: list[DetectedAgent] | None = None,
    exclusions: RunExclusions | None = None,
) -> DetectedFeatures:
    """Detect project features from file structure and content.

    Populates DetectedFeatures for capability-gate level detection.

    Args:
        target: Project root path
        agents: Pre-detected agents (avoids redundant filesystem scan)
        exclusions: The run's exclusions; a folder or file it leaves out is not counted (default: the project's config)

    Returns:
        DetectedFeatures with all capability fields populated
    """
    features = DetectedFeatures()

    # Agents already detected for this target, if the caller ran discovery once —
    # avoids a redundant filesystem scan. Every capability-gate field below is
    # computed per detected agent, from that agent's own config.yml, rather than
    # a fixed Claude-path list, so a Copilot, Codex, Cursor or Antigravity project
    # gates on its own declared surfaces.
    # An agent held only for files the user named stands for the run's agent, whose surfaces the level reads.
    resolved_agents = agents if agents is not None else detect_agents(run, target)
    agent_ids = {a.stands_for or a.agent_type.id for a in resolved_agents}
    scan = scan_for_target(run.project_config(target), target, exclusions)

    # An instruction file at the root, or any inside the project, gives L1.
    # Scope the count to files under `target` — user-level memories like
    # `~/.claude/CLAUDE.md` get pulled in by claude's user-scope patterns,
    # but they are not part of the project's instruction-file inventory and
    # would inflate the L2 gate (`has_multiple_instruction_files`).
    all_instruction_files = get_all_instruction_files(run, target, agents=resolved_agents)
    project_instruction_files = [f for f in all_instruction_files if is_under(f, target)]
    features.discovery.has_multiple_instruction_files = len(project_instruction_files) > 1
    features.has_instruction_file = (target / "CLAUDE.md").exists() or bool(project_instruction_files)

    # L3 capabilities — path-scoped rules (or, for an agent with no such type
    # of its own, a real nested instruction file below root).
    features.has_path_scoped_rules = _detect_path_scoped_rules(run, target, resolved_agents, scan)

    # L4/L5 capabilities — skills / sub-agents, per detected agent's own config.yml
    features.has_skills_dir = any(_agent_has_surface(run, target, agent_id, "skills", scan) for agent_id in agent_ids)
    features.has_subagents = any(_agent_has_surface(run, target, agent_id, "agents", scan) for agent_id in agent_ids)

    # L6 capability — hooks, per detected agent's own config.yml. A folder of
    # plain git hooks is not an agent surface and adds no level.
    features.hook_files = tuple(
        f for agent_id in sorted(agent_ids) for f in _agent_hook_files(run, target, agent_id, scan)
    )
    features.hooks = tuple(
        e for agent_id in sorted(agent_ids) for e in _agent_hook_entries(run, target, agent_id, scan)
    )

    # L7 capabilities — adaptive: each detected agent's own repo-scoped memory
    # surfaces, plus Claude's user-scope auto-memory when Claude is detected.
    features.memory.has_memory_dir = any(
        _agent_has_surface(run, target, agent_id, surface, scan)
        for agent_id in agent_ids
        for surface in sorted(MEMORY_SURFACES)
    )
    features.memory.has_auto_memory = "claude" in agent_ids and _detect_auto_memory(run.home().user_home, target)

    return features


def _hooks_key_is_set(settings_path: Path, hook_configs: dict[Path, HookConfig | None]) -> bool:
    """True when the file declares a non-empty `hooks` block."""
    config = scan_hook_config(hook_configs, settings_path)
    return config is not None and isinstance(config.data, dict) and bool(config.data.get("hooks"))


def scan_hook_config(hook_configs: dict[Path, HookConfig | None], path: Path) -> HookConfig | None:
    """The hook config at `path`, read the first time it is asked for and kept in `hook_configs`."""
    if path not in hook_configs:
        hook_configs[path] = read_hook_config(path)
    return hook_configs[path]


def kept(exclusions: RunExclusions, paths: list[Path]) -> list[Path]:
    """`paths` without the files the run leaves out (a file the user named is never left out)."""
    return [p for p in paths if not leaves_out(exclusions, p)]


def scan_for_target(config: ProjectConfig, target: Path, exclusions: RunExclusions | None = None) -> SurfaceScan:
    """The scan for `target` under `exclusions` (the project `config`'s when none is given)."""
    return SurfaceScan(exclusions=exclusions or load_run_exclusions(config, target))


def _surface_patterns(target: Path, spec: JsonObject, scan: SurfaceScan, *, repo_only: bool = True) -> list[str]:
    """A file type's project-level patterns, with plugin-root patterns expanded against the
    plugin roots found under `target` exactly as discovery expands them (excluded folders
    are not searched). `repo_only=False` keeps the user-scope (`~/...`) and absolute patterns too."""
    patterns = extract_patterns(spec)
    return expand_plugin_patterns(
        [p for p in patterns if not is_rooted_pattern(p)] if repo_only else patterns,
        target,
        scan.exclusions,
        scan.roots_by_marker,
    )


def _agent_surface_files(
    run: RunContext, target: Path, agent_id: str, surface_name: str, scan: SurfaceScan
) -> list[Path]:
    """Files matching `agent_id`'s declared `surface_name` file type under `target`.

    Reads the file type straight from the agent's own `config.yml` — a `skills`,
    `agents`, `hooks` or `mcp` surface is wherever that agent's own docs say it is,
    not a fixed Claude path.
    """
    file_types = load_config_file_types(run.rules().file_type_documents(agent_id))
    if not file_types:
        return []
    spec = file_types.get(surface_name)
    if not isinstance(spec, dict):
        return []
    patterns = _surface_patterns(target, spec, scan)
    if not patterns:
        return []
    return kept(
        scan.exclusions, glob_file_type_patterns(run, target, patterns, extract_properties(spec), scan.exclusions)
    )


def _agent_has_surface(run: RunContext, target: Path, agent_id: str, surface_name: str, scan: SurfaceScan) -> bool:
    """True when `agent_id` declares `surface_name` and a file matches it under `target`."""
    return bool(_agent_surface_files(run, target, agent_id, surface_name, scan))


def _hooks_spec(file_types: JsonObject | None) -> JsonObject | None:
    """The `hooks` file type among an agent's `file_types`; None when it declares none."""
    spec = file_types.get("hooks") if file_types else None
    return spec if isinstance(spec, dict) else None


def _hook_scope_matches(
    run: RunContext, target: Path, spec: JsonObject, scan: SurfaceScan, *, repo_only: bool
) -> list[tuple[str, Path]]:
    """Each file of an agent's hooks surface `spec` with the scope of that surface it sits in.

    Every scope the surface models is read (project, local, user, plugin, managed), or only
    the repo-scoped patterns when `repo_only`. A file two scopes both match is listed once,
    under the first.
    """
    scopes = spec.get("scopes")
    by_scope = scopes if isinstance(scopes, dict) else {"project": spec}
    props = extract_properties(spec)
    seen: set[Path] = set()
    found: list[tuple[str, Path]] = []
    for scope, scope_spec in by_scope.items():
        if not isinstance(scope_spec, dict):
            continue
        patterns = _surface_patterns(
            target, {"scopes": {scope: scope_spec}} if scopes else spec, scan, repo_only=repo_only
        )
        for match in kept(scan.exclusions, glob_file_type_patterns(run, target, patterns, props, scan.exclusions)):
            if match not in seen:
                seen.add(match)
                found.append((scope, match))
    return found


def _agent_hook_files(run: RunContext, target: Path, agent_id: str, scan: SurfaceScan) -> list[Path]:
    """The repo-scoped files of `agent_id`'s hooks surface that carry a real hook entry.

    A hooks surface that shares its file with the agent's general config file
    (Claude nests hooks inside `.claude/settings.json`, which also carries
    `permissions` and other settings) only counts when that file's `hooks` key is
    non-empty — the file's mere existence says nothing about hooks. A surface with
    its own dedicated file (Cursor's `.cursor/hooks.json`, Copilot's
    `.github/hooks/*.json`, Codex's `.codex/hooks.json`, Antigravity's
    `.agents/hooks.json`) counts on existence, matching every other surface check.
    """
    file_types = load_config_file_types(run.rules().file_type_documents(agent_id)) or {}
    spec = _hooks_spec(file_types)
    config_spec = file_types.get("config")
    config_patterns = extract_patterns(config_spec) if isinstance(config_spec, dict) else []
    own_patterns = {p for p in extract_patterns(spec) if not is_rooted_pattern(p)} if spec else set()
    shared_patterns = list(own_patterns & set(config_patterns))
    counted: list[Path] = []
    for _scope, match, inline in _hook_surface_matches(run, target, file_types, scan, repo_only=True):
        dedicated = not inline and (not shared_patterns or not matches_any_glob(match, shared_patterns, target))
        if dedicated or _hooks_key_is_set(match, scan.hook_configs):
            counted.append(match)
    return counted


def _hook_surface_matches(
    run: RunContext, target: Path, file_types: JsonObject, scan: SurfaceScan, *, repo_only: bool
) -> list[tuple[str, Path, bool]]:
    """Each file that can carry an agent's hooks, with its scope and whether it holds them inline.

    The files of the agent's `hooks` file type, then those of every file type that declares
    `inline_hooks: true` (Codex's `config` and `nested_config`, whose `config.toml` may hold a
    `[hooks]` table). A file two types both match is listed once, under the first.
    """
    hooks = _hooks_spec(file_types)
    surfaces = [(hooks, False)] if hooks is not None else []
    surfaces.extend(
        (spec, True) for spec in file_types.values() if isinstance(spec, dict) and spec.get("inline_hooks") is True
    )
    seen: set[Path] = set()
    found: list[tuple[str, Path, bool]] = []
    for spec, inline in surfaces:
        for scope, path in _hook_scope_matches(run, target, spec, scan, repo_only=repo_only):
            if path not in seen:
                seen.add(path)
                found.append((scope, path, inline))
    return found


def _hook_file_label(path: Path, anchors: PathAnchors) -> str:
    """A hook file as shown to the user: project-relative, `~/`-relative in the home folder, else absolute. The
    root of `anchors` is the resolved project root."""
    resolved = safe_resolve(path)
    if under_anchors(resolved, anchors):
        return path_key(resolved.as_posix(), anchors)
    return path.as_posix()


def _agent_hook_entries(run: RunContext, target: Path, agent_id: str, scan: SurfaceScan) -> list[HookEntry]:
    """Every hook handler in every file of `agent_id`'s hooks surface, in every scope it models."""
    entries: list[HookEntry] = []
    file_types = load_config_file_types(run.rules().file_type_documents(agent_id)) or {}
    anchors = run.home().anchors(safe_resolve(target))
    for scope, path, inline in _hook_surface_matches(run, target, file_types, scan, repo_only=False):
        config = scan_hook_config(scan.hook_configs, path)
        data = config.data if config else None
        if inline and not (isinstance(data, dict) and isinstance(data.get("hooks"), dict)):
            continue  # a config file holds hooks only in its `hooks` table; its other tables are not events
        label = _hook_file_label(path, anchors)
        entries.extend(HookEntry(agent_id, site.event, site.matcher, scope, label) for site in hook_sites(data))
    return entries


def _agent_declares_path_scoped(file_types: JsonObject | None) -> bool:
    """True when an agent's `file_types` declare any `scope: path_scoped` file type."""
    if not file_types:
        return False
    return any(isinstance(ft, dict) and ft.get("scope") == "path_scoped" for ft in file_types.values())


def _agent_nested_instruction_files(run: RunContext, target: Path, agent_id: str, scan: SurfaceScan) -> list[Path]:
    """Real nested on-demand instruction files below `target` for `agent_id`.

    Codex and Antigravity scope instructions per directory through a nested
    on-demand instruction type (`scope: nested, loading: on_demand` —
    `nested_context`) rather than a frontmatter path-scoped rule file. That type
    is their own equivalent of Claude/Cursor/Copilot's `scope: path_scoped`
    surface, so an agent with no `path_scoped` type reads L3 from here instead —
    only counted when at least one such file genuinely exists below the project
    root (the type's own `scope: nested` glob already excludes the root file
    itself, which belongs to `main`).
    """
    file_types = load_config_file_types(run.rules().file_type_documents(agent_id))
    if not file_types:
        return []
    found: list[Path] = []
    for ft in file_types.values():
        if not isinstance(ft, dict) or ft.get("scope") != "nested" or ft.get("loading") != "on_demand":
            continue
        patterns = _surface_patterns(target, ft, scan)
        if not patterns:
            continue
        found.extend(
            kept(
                scan.exclusions, glob_file_type_patterns(run, target, patterns, extract_properties(ft), scan.exclusions)
            )
        )
    return found


def _detect_auto_memory(user_home: Path, target: Path) -> bool:
    """True when the user-scope auto-memory dir for this project exists."""
    auto_memory_root = claude_project_dir(user_home, target) / "memory"
    if not auto_memory_root.exists():
        return False
    try:
        return has_entries(auto_memory_root)
    except OSError:
        return False
