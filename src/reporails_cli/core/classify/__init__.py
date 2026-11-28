"""File classification engine — typed file targeting for rules.

Replaces the template variable system. Agent configs declare file_types
with glob patterns and properties. Rules declare match criteria. The
classification engine resolves files to types and matches rules to files.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from reporails_cli.core.classify.content_format import detect_content_format
from reporails_cli.core.classify.generic_type import STANDALONE_TYPE_NAME, make_generic_classified, named_classes
from reporails_cli.core.classify.link_walker import walk_markdown_links
from reporails_cli.core.classify.vcs import ignored_paths, with_default_vcs
from reporails_cli.core.discovery.agent_config import (
    extract_patterns,
    extract_properties,
    extract_scope_vcs,
    load_config_file_types,
)
from reporails_cli.core.discovery.agent_discovery import is_memory_recall_entry
from reporails_cli.core.discovery.plugin_roots import config_pattern_hits
from reporails_cli.core.discovery.project_root import resolve_project_root
from reporails_cli.core.discovery.surface_config import surface_include_patterns
from reporails_cli.core.platform.contract.json_value import JsonObject, JsonValue
from reporails_cli.core.platform.dto.classify import LinkEdge
from reporails_cli.core.platform.dto.discovery import RunExclusions
from reporails_cli.core.platform.dto.models import ClassifiedFile, FileTypeDeclaration
from reporails_cli.core.platform.dto.ports import GitIgnored
from reporails_cli.core.platform.dto.results import ProjectConfig
from reporails_cli.core.platform.utils.file_read import read_file_text
from reporails_cli.core.platform.utils.utils import is_loose_leaf_pattern

if TYPE_CHECKING:
    from reporails_cli.core.platform.config.run_context import RunContext


def load_file_types(
    documents: Iterable[Mapping[str, JsonValue]],
    agent: str,
    config: ProjectConfig | None = None,
) -> list[FileTypeDeclaration]:
    """Load file_types from the agent config `documents`, with optional project overrides.

    The first document with a `file_types` section is read. When `config` (the project's config) is provided,
    merges per-surface `include` / `exclude` patterns plus `agents.<id>.fallback_filenames` into the matching
    FileTypeDeclarations.

    Args:
        documents: The agent's `config.yml` mappings, in the order to search them
        agent: Agent identifier (e.g., "claude")
        config: Optional project config whose surface overrides are merged in

    Returns:
        List of FileTypeDeclaration, empty if no config found
    """
    file_types_data = load_config_file_types(documents)
    if file_types_data is None:
        return []
    decls = _parse_file_types(file_types_data)
    if config is not None:
        decls = _apply_project_overrides(decls, agent, config)
    return decls


def _apply_project_overrides(
    declarations: list[FileTypeDeclaration],
    agent: str,
    config: ProjectConfig,
) -> list[FileTypeDeclaration]:
    """Merge project config overrides into FileTypeDeclarations.

    Adds patterns from `surfaces.<agent>.<file_type>.include` and Codex
    `agents.<agent>.fallback_filenames` (for `main`) so classification can
    match user-configured fallback instruction files.
    """
    out: list[FileTypeDeclaration] = []
    for decl in declarations:
        extra = surface_include_patterns(agent, decl.name, config)
        if extra:
            out.append(
                FileTypeDeclaration(
                    name=decl.name,
                    patterns=decl.patterns + tuple(extra),
                    required=decl.required,
                    properties=decl.properties,
                    entry_patterns=decl.entry_patterns,
                    pattern_vcs=decl.pattern_vcs,
                )
            )
        else:
            out.append(decl)
    return out


def _parse_file_types(data: JsonObject) -> list[FileTypeDeclaration]:
    """Parse file_types dict from agent config into FileTypeDeclaration list.

    Supports both v0.3.0 (patterns + properties nested) and v0.5.0
    (scopes with patterns, properties flattened) schema versions.
    """
    declarations: list[FileTypeDeclaration] = []
    for name, spec in data.items():
        if not isinstance(spec, dict):
            continue
        patterns = extract_patterns(spec)
        # v0.3.0: properties nested; v0.5.0: flattened at file type level
        props = extract_properties(spec)
        declarations.append(
            FileTypeDeclaration(
                name=name,
                patterns=tuple(str(p) for p in patterns),
                required=spec.get("required", False) is True,
                properties=props,
                entry_patterns=tuple(str(p) for p in extract_patterns(spec, "entry_patterns")),
                pattern_vcs=extract_scope_vcs(spec),
            )
        )
    return declarations


def _compute_ancestor_chain(scan_root: Path) -> set[Path]:
    """Directories from scan_root UP to the project root, inclusive.

    Used by classify_files to distinguish files loaded eagerly by the agent
    (in cwd's ancestor chain) from files loaded on-demand (in descendant
    subdirectories). Mirrors the agent's actual loading model.
    """
    root = resolve_project_root(scan_root)
    chain: set[Path] = set()
    current = scan_root if scan_root.is_dir() else scan_root.parent
    while True:
        chain.add(current)
        if current in (root, current.parent):
            break
        current = current.parent
    return chain


def location_matches_mode(
    file_path: Path,
    properties: Mapping[str, str | list[str]],
    ancestor_chain: set[Path],
    matched_pattern: str,
) -> bool:
    """Check whether file's location fits the loading model its file_type `properties` declare.

    Eager global file_types (scope=global, loading=session_start) — like
    `main`, `override`, `agents_md`, `cross_read` — match only files in cwd's
    ancestor chain WHEN the matched pattern is a loose leaf glob (`**/X.md`
    or bare `X.md`). For path-prefixed patterns like `.github/X.md` the
    pattern itself constrains location, so the ancestor-chain check is
    skipped.

    Nested file_types (scope=nested) match only files OUTSIDE the ancestor
    chain (descendants of cwd). Subtree applicability comes from file location
    (no frontmatter); the agent loads these when descending into subdirs.

    Other file_types (path_scoped rules, skills, agents, configs, etc.)
    match anywhere their patterns find them.
    """
    scope = properties.get("scope")
    loading = properties.get("loading")
    parent = file_path.parent
    in_ancestor_chain = parent in ancestor_chain

    if scope == "global" and loading == "session_start":
        # Only enforce ancestor-chain for loose leaf patterns; path-prefixed
        # patterns already pin the file's location via the pattern itself.
        if is_loose_leaf_pattern(matched_pattern):
            return in_ancestor_chain
        return True
    if scope == "nested":
        return not in_ancestor_chain
    return True


def _with_skill_folder(
    ft: FileTypeDeclaration, file_path: Path, skills: Mapping[str, str] | None, matched_pattern: str
) -> dict[str, str | list[str]]:
    """The declaration's properties, `vcs` taken from the scope holding the matched pattern; a `skills` file adds
    its folder as `skill`."""
    props = dict(ft.properties)
    if matched_pattern in ft.pattern_vcs:
        props["vcs"] = ft.pattern_vcs[matched_pattern]
    if ft.name == "skills" and skills is not None:
        props["skill"] = skills[file_path.as_posix()]
        props["skill_entry_patterns"] = list(ft.entry_patterns)
    return props


def _classify_one(
    file_path: Path,
    scan_root: Path,
    file_types: list[FileTypeDeclaration],
    ancestor_chain: set[Path],
    run: RunContext,
    *,
    skills: Mapping[str, str] | None,
    ignored: frozenset[Path],
) -> ClassifiedFile | None:
    """The first file type `file_path` matches as a ClassifiedFile, None when it matches none."""
    try:
        rel = file_path.relative_to(scan_root).as_posix()
    except ValueError:
        rel = file_path.as_posix()

    for ft in file_types:
        # A pattern that matches but fails the location check (e.g. a shared
        # loose leaf like `**/CLAUDE.md`) does not block a later, more
        # specific pattern of the SAME file_type (e.g. `~/.claude/CLAUDE.md`)
        # from getting a turn — each matching pattern is tried in order.
        matched_pattern = next(
            (
                pattern
                for pattern in ft.patterns
                if config_pattern_hits(run, file_path, rel, pattern, scan_root)
                and location_matches_mode(file_path, ft.properties, ancestor_chain, pattern)
            ),
            None,
        )
        if matched_pattern is None:
            continue
        if ft.name == "skills" and skills is not None and file_path.as_posix() not in skills:
            continue
        props = _with_skill_folder(ft, file_path, skills, matched_pattern)
        # Per-entry memory loading: only MEMORY.md is the eager index;
        # sibling entries are recalled on-demand.
        if is_memory_recall_entry(ft.name, file_path.name):
            props["loading"] = "on_demand"
        # Detect content_format for freeform files
        fmt = props.get("format")
        is_freeform = fmt == "freeform" or (isinstance(fmt, list) and "freeform" in fmt)
        if is_freeform and "content_format" not in props:
            try:
                cf = detect_content_format(read_file_text(file_path, errors="replace"))
                if cf:
                    props["content_format"] = cf
            except OSError:
                pass
        return ClassifiedFile(
            path=file_path, file_type=ft.name, properties=with_default_vcs(props, file_path, scan_root, ignored)
        )  # first valid match wins
    return None


def _classify_unnamed(
    files: list[Path],
    scan_root: Path,
    file_types: list[FileTypeDeclaration],
    run: RunContext,
    *,
    skills: Mapping[str, str] | None,
    ignored: frozenset[Path],
) -> list[ClassifiedFile]:
    """The files that match a file type, each as its first match, in the order given."""
    ancestor_chain = _compute_ancestor_chain(scan_root)
    matches = (
        _classify_one(file_path, scan_root, file_types, ancestor_chain, run, skills=skills, ignored=ignored)
        for file_path in files
    )
    return [cf for cf in matches if cf is not None]


def classify_files(
    scan_root: Path,
    files: list[Path],
    file_types: list[FileTypeDeclaration],
    run: RunContext,
    *,
    generic_scanning: bool = False,
    skills: Mapping[str, str] | None = None,
    exclusions: RunExclusions | None = None,
    git_ignored: GitIgnored | None = None,
) -> list[ClassifiedFile]:
    """Classify files against type declarations. First pattern match wins.

    File_type semantics drive ancestor-vs-descendant disambiguation: when
    two file_types share a pattern (e.g. main and nested_context both use
    **/CLAUDE.md), the file's location relative to scan_root's ancestor
    chain decides which declaration wins.

    For freeform files, content_format is detected from file content.

    When `generic_scanning` is True, after pattern-based classification
    the classifier walks Markdown links from each classified file and
    assigns `file_type: "generic"` to any in-tree `.md` files reachable
    via those links that aren't already classified. See `link_walker.py`
    for the walk implementation.

    Args:
        scan_root: Project root / cwd-equivalent for relative paths and
            ancestor-chain anchoring.
        files: Files to classify
        file_types: Type declarations from agent config
        run: The run whose home folder and `~` expansion a `~` pattern is matched with
        generic_scanning: When True, extend with link-reachability pass
        skills: Skill folder of each file that sits in a skill, keyed by file path.
            When given, a file is typed `skills` only if it is a key, and carries its
            folder as the `skill` property. None leaves the `skills` type to the pattern.
        exclusions: The run's exclusions; the link walk skips any target they leave out. A named
            file they hold the class of (`unlisted`) takes that class; the walk does not re-type it,
            and a `standalone` one is not walked from.
        git_ignored: Tells which of the files git ignores; such a file reads `vcs: gitignored` unless its file
            type declares a `vcs`. None leaves every file under `scan_root` `committed`.

    Returns:
        List of ClassifiedFile for matched files
    """
    # A file target (e.g. `ails check ./CLAUDE.md`) arrives as scan_root;
    # normalize to its parent dir so relative paths and the ancestor chain
    # reproduce the whole-project result instead of yielding empty matches.
    if not scan_root.is_dir():
        scan_root = scan_root.parent

    named = named_classes(files, exclusions)
    ignored = ignored_paths(git_ignored, scan_root, files)
    classified = _classify_unnamed(
        [f for f in files if f not in named], scan_root, file_types, run, skills=skills, ignored=ignored
    )
    standalone = [cf for cf in named.values() if cf.file_type == STANDALONE_TYPE_NAME]
    loaded = classified + [cf for cf in named.values() if cf.file_type != STANDALONE_TYPE_NAME]
    if generic_scanning:
        held = {cf.path for cf in standalone}
        return [*loaded, *_classify_generic_via_links(scan_root, loaded, held, exclusions, git_ignored), *standalone]
    return [*loaded, *standalone]


def _classify_generic_via_links(
    scan_root: Path,
    classified: list[ClassifiedFile],
    held: set[Path],
    exclusions: RunExclusions | None,
    git_ignored: GitIgnored | None,
) -> list[ClassifiedFile]:
    """BFS Markdown links + `@<path>` imports from classified files; a `held` file is never a target.

    Reachable `.md` files are classified as `file_type: generic` with
    edge-attribution properties — `link_source_type`, `link_source_path`,
    `link_depth`, `loading_verb` — set from the incoming `LinkEdge` set.

    """
    seed_map: dict[Path, str] = {cf.path: cf.file_type for cf in classified}
    edges = walk_markdown_links(seed_map, scan_root, set(seed_map) | held, exclusions=exclusions)

    by_target: dict[Path, list[LinkEdge]] = {}
    for edge in edges:
        by_target.setdefault(edge.target, []).append(edge)

    ignored = ignored_paths(git_ignored, scan_root, list(by_target))
    return [
        make_generic_classified(target, target_edges, scan_root, ignored)
        for target, target_edges in sorted(by_target.items())
    ]
