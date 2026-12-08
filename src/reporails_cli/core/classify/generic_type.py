"""Synthesizer for the `generic`, `referenced` and `standalone` file classes.

`generic` and `referenced` are link-reached files, with different harness loading models:

- `generic` — reached via `@<path>` import in a Claude/Antigravity surface. The
  harness auto-loads the imported content alongside its parent, so the
  file is genuinely present in the agent's context budget.
- `referenced` — reached only via `[text](path)` / `[ref]: path` markdown
  link. The harness does NOT auto-load these; the agent only sees them if
  it explicitly issues a `Read` tool call. From a rule-pressure standpoint
  these files are discoverable, not loaded.

A file reached via BOTH import and link is classified `generic` — the
import path's auto-load guarantee dominates the link-only path's
discoverability.

`standalone` is a markdown file the user names that no agent loads and no `@` import from the
project's loaded files reaches. It loads only when invoked, together with the named files in its own folder.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

from reporails_cli.core.classify.content_format import read_content_format
from reporails_cli.core.classify.link_walker import walk_markdown_links
from reporails_cli.core.classify.vcs import ignored_paths, with_default_vcs
from reporails_cli.core.discovery.agent_discovery import MEMORY_SURFACES
from reporails_cli.core.discovery.walk import is_markdown_file, safe_resolve
from reporails_cli.core.platform.contract.errors import ConfigUnreadableError
from reporails_cli.core.platform.dto.classify import STANDALONE_TYPE_NAME, LinkEdge
from reporails_cli.core.platform.dto.discovery import RunExclusions
from reporails_cli.core.platform.dto.models import ClassifiedFile
from reporails_cli.core.platform.dto.ports import GitIgnored
from reporails_cli.core.platform.dto.results import FileTypeModel

GENERIC_TYPE_NAME = "generic"
REFERENCED_TYPE_NAME = "referenced"

# Source surfaces whose files load eagerly when in context. A generic
# file pointed at by any of these inherits `loading: session_start`.
_EAGER_SOURCES: frozenset[str] = frozenset({"main"}) | MEMORY_SURFACES


def make_generic_classified(
    path: Path,
    edges: list[LinkEdge],
    project_root: Path,
    ignored: frozenset[Path],
) -> ClassifiedFile:
    """Build a `ClassifiedFile` for `path` with `link_*` properties aggregated from `edges`.

    Routes to `file_type: generic` when any edge is an `@<path>` import
    (harness auto-loads it), `file_type: referenced` when only
    `[text](path)` markdown links reach it (discoverable, not loaded).
    """
    source_types = sorted({edge.source_type for edge in edges})
    source_paths = sorted({_rel_or_str(edge.source, project_root) for edge in edges})
    verbs = sorted({edge.verb for edge in edges})
    min_depth = min((edge.depth for edge in edges), default=0)

    is_imported = "imported" in verbs

    if is_imported:
        loading = "session_start" if any(st in _EAGER_SOURCES for st in source_types) else "on_demand"
        scope = "path_scoped"
        file_type = GENERIC_TYPE_NAME
    else:
        # Only `read` verbs reached this file — markdown-link only.
        # The harness does not auto-load; this is discoverable content the agent reads when it
        # chooses to, whatever file it works on: no path filter scopes it.
        loading = "discoverable"
        scope = "global"
        file_type = REFERENCED_TYPE_NAME

    properties: dict[str, str | list[str]] = {
        "format": "freeform",
        "scope": scope,
        "loading": loading,
        "lifecycle": "static",
        "maintainer": "human",
        "link_source_type": source_types,
        "link_source_path": source_paths,
        "link_depth": str(min_depth),
        "loading_verb": verbs,
    }

    return ClassifiedFile(
        path=path,
        file_type=file_type,
        properties=with_default_vcs(properties, path, project_root, ignored),
    )


def _rel_or_str(source: Path, project_root: Path) -> str:
    """Project-relative POSIX string when possible, absolute POSIX otherwise."""
    try:
        return source.relative_to(project_root.resolve()).as_posix()
    except ValueError:
        return source.as_posix()


def standalone_model(file_types: Mapping[str, FileTypeModel], config_path: Path) -> FileTypeModel:
    """The loading model the generic agent's config at `config_path` declares for a `standalone` file, among its
    `file_types`.

    Raises ConfigUnreadableError naming `config_path` and `file_types.standalone` when the config declares none."""
    declared = file_types.get(STANDALONE_TYPE_NAME)
    if declared is None:
        raise ConfigUnreadableError(
            f"{config_path}: file_types.{STANDALONE_TYPE_NAME} is missing; the generic agent config must declare "
            f"a `{STANDALONE_TYPE_NAME}` file type (its loading, scope and co_load)"
        )
    return declared


def make_standalone_classified(
    path: Path, project_root: Path, ignored: frozenset[Path], declared: Mapping[str, str | list[str]]
) -> ClassifiedFile:
    """The `ClassifiedFile` of a named file no agent loads and no `@` import reaches, holding the `declared`
    properties of the generic agent's `standalone` file type."""
    properties: dict[str, str | list[str]] = {**declared, "maintainer": "human"}
    if content_format := read_content_format(path):
        properties["content_format"] = content_format
    return ClassifiedFile(
        path=path,
        file_type=STANDALONE_TYPE_NAME,
        properties=with_default_vcs(properties, path, project_root, ignored),
    )


def classify_named_unlisted(
    named: Iterable[Path],
    loaded: Callable[[], Mapping[Path, str]],
    project_root: Path,
    *,
    listed: Callable[[Path], bool],
    listing: frozenset[Path],
    exclusions: RunExclusions,
    standalone: Callable[[], Mapping[str, str | list[str]]],
    git_ignored: GitIgnored | None = None,
) -> tuple[ClassifiedFile, ...]:
    """The class of each named markdown file no agent lists, each at its resolved path.

    A file `listed` holds (under every spelling it reads, as given and resolved) is not one of them. Each other file is
    `generic` when a chain of `@` imports from the project's `loaded` files (each with its file type) reaches it,
    else `standalone`: a markdown link does not load a file, so an import in a file only a link reaches loads
    nothing. A file a capability target lists (`listing`, resolved) is `referenced` instead of `standalone`, which
    holds the properties of the `standalone` model.
    `loaded` is read only when there is such a file. A file `git_ignored` lists reads `vcs: gitignored`.
    """
    unlisted = sorted({safe_resolve(path) for path in named if is_markdown_file(path) and not listed(path)})
    if not unlisted:
        return ()
    held = set(unlisted)
    ignored = ignored_paths(git_ignored, project_root, unlisted)
    seeds = {path: file_type for path, file_type in loaded().items() if safe_resolve(path) not in held}
    edges = walk_markdown_links(seeds, project_root, set(seeds), exclusions=exclusions)
    loading = _loading_imports(edges, {safe_resolve(path) for path in seeds})
    links = _link_edges(edges)
    return tuple(
        make_generic_classified(path, loading[path], project_root, ignored)
        if path in loading
        else make_generic_classified(path, links.get(path, []), project_root, ignored)
        if path in listing
        else make_standalone_classified(path, project_root, ignored, standalone())
        for path in unlisted
    )


def _link_edges(edges: list[LinkEdge]) -> dict[Path, list[LinkEdge]]:
    """The edges that are not `@` imports, keyed by the file each one points to."""
    links: dict[Path, list[LinkEdge]] = {}
    for edge in edges:
        if edge.verb != "imported":
            links.setdefault(edge.target, []).append(edge)
    return links


def _loading_imports(edges: list[LinkEdge], seeds: set[Path]) -> dict[Path, list[LinkEdge]]:
    """The `@` import edges into each file a chain of imports from `seeds` reaches, keyed by that file.

    An import in a file no such chain reaches loads nothing, so its edge is left out.
    """
    imports: dict[Path, list[LinkEdge]] = {}
    for edge in edges:
        if edge.verb == "imported":
            imports.setdefault(edge.source, []).append(edge)
    loaded = set(seeds)
    frontier = list(seeds)
    loading: dict[Path, list[LinkEdge]] = {}
    while frontier:
        for edge in imports.get(frontier.pop(), []):
            loading.setdefault(edge.target, []).append(edge)
            if edge.target not in loaded:
                loaded.add(edge.target)
                frontier.append(edge.target)
    return loading


def named_classes(files: Iterable[Path], exclusions: RunExclusions | None) -> dict[Path, ClassifiedFile]:
    """The class `exclusions` holds for each of `files` the user named and no agent lists, at the path in `files`."""
    if exclusions is None or not exclusions.unlisted:
        return {}
    by_path = exclusions.unlisted_by_path
    return {f: by_path[real].model_copy(update={"path": f}) for f in files if (real := safe_resolve(f)) in by_path}


def standalone_files(unlisted: tuple[ClassifiedFile, ...]) -> frozenset[Path]:
    """The resolved files among the `unlisted` named files that hold the `standalone` type."""
    return frozenset(cf.path for cf in unlisted if cf.file_type == STANDALONE_TYPE_NAME)
