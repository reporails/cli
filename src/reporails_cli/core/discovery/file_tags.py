"""Path-based file-type tagging — the single source for `path -> surface tag`.

Distinct from `classify_files` (config-driven, returns `ClassifiedFile` with a resolved
`file_type`): this is the lightweight path-shape classifier for when only the path is in
hand. `classify_file` maps a path to its surface tag, with the structural-directory
precedence defined here.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from reporails_cli.core.discovery.agent_config import bundled_file_types
from reporails_cli.core.discovery.agent_discovery import MEMORY_SURFACES
from reporails_cli.core.discovery.agent_surfaces import (
    agent_main_literal_paths,
    agent_main_names,
    agent_rule_surface_markers,
)
from reporails_cli.core.discovery.walk import safe_resolve
from reporails_cli.core.platform.contract.errors import BundledConfigMissingError
from reporails_cli.core.platform.contract.glob_pattern import glob_matches
from reporails_cli.core.platform.contract.json_value import JsonValue, as_object, pattern_list
from reporails_cli.core.platform.dto.discovery import AgentSurfaceTables

if TYPE_CHECKING:
    from reporails_cli.core.platform.config.run_context import RunContext

_CONFIG_NAMES = frozenset(("settings.json", ".mcp.json", "config.yml", "settings.local.json"))

# The config `file_type` property that marks a machine-config surface: these files
# carry no authored prose, so the prose-quality rules declare
# `surface_mutations: {config: {applies: false}}` and the `config` tag is what
# routes them there. The surfaces themselves are derived from the bundled agent
# configs — see `_config_surface_patterns`.
_SCHEMA_VALIDATED = "schema_validated"


def _dir_name_from_pattern(pattern: str) -> str | None:
    """Return the terminal literal directory segment of a directory-glob pattern.

    `~/.claude/projects/*/memory/` -> `memory`; `.claude/agent-memory-local/*/`
    -> `agent-memory-local`. Returns None for a non-directory pattern (no trailing
    `/`) or one with no literal segment.
    """
    if not pattern.endswith("/"):
        return None
    literals = [seg for seg in pattern.strip("/").split("/") if seg and seg not in ("*", "**", "~")]
    return literals[-1] if literals else None


def _memory_surface_dirs(documents: Iterable[Mapping[str, JsonValue]]) -> frozenset[str]:
    """Return the set of directory names that mark a memory surface.

    Derived from the bundled agent config `documents`, the `framework/rules/*/config.yml` `memory` +
    `subagent_memory` file_type scope patterns, so a memory scope added to config
    is recognized here without a second edit and every declared scope is covered.
    Raises `BundledConfigMissingError` when no bundled config declares a memory scope.
    """
    names: set[str] = set()
    for file_types in bundled_file_types(documents):
        for ft_name, ft in file_types.items():
            if ft_name not in MEMORY_SURFACES or not isinstance(ft, dict):
                continue
            for scope in as_object(ft.get("scopes")).values():
                for pattern in pattern_list(as_object(scope).get("patterns")):
                    name = _dir_name_from_pattern(pattern)
                    if name:
                        names.add(name)
    if not names:
        raise BundledConfigMissingError("no bundled agent config declares a memory surface")
    return frozenset(names)


def _config_surface_patterns(documents: Iterable[Mapping[str, JsonValue]]) -> tuple[str, ...]:
    """Lowercased glob patterns for every declared machine-config surface.

    Derived from the bundled `framework/rules/*/config.yml`: every file_type
    whose `format` is `schema_validated`, over all of its scope patterns. Same shape
    as `_memory_surface_dirs` — config is the source, so a surface added there is
    recognized here without a second edit.

    A suffix guess (`.json` / `.toml`) cannot stand in for this: the shipped set
    includes `.codex/rules/*.rules`, `**/agents/openai.yaml` and
    `.gemini/extensions/**`, which a suffix test tags as prose and so leaves the
    prose-quality rules firing on machine config. Patterns are lowercased, with the
    home and any-depth prefixes dropped, for `_matches_config_surface`. Raises
    `BundledConfigMissingError` when no bundled config declares one.
    """
    patterns: set[str] = set()
    for file_types in bundled_file_types(documents):
        for ft in file_types.values():
            if not isinstance(ft, dict) or ft.get("format") != _SCHEMA_VALIDATED:
                continue
            for scope in as_object(ft.get("scopes")).values():
                for pattern in pattern_list(as_object(scope).get("patterns")):
                    parts = (seg for seg in pattern.strip("/").lower().split("/") if seg and seg not in ("~", "**"))
                    segs = (*parts, *(("**",) if pattern.rstrip("/").endswith("**") else ()))
                    if segs and segs != ("**",):
                        patterns.add("/".join(segs))
    if not patterns:
        raise BundledConfigMissingError("no bundled agent config declares a machine-config surface")
    return tuple(sorted(patterns))


def agent_surface_tables(run: RunContext) -> AgentSurfaceTables:
    """Build the agent-config tables (memory dirs, config patterns, main names and paths, rule markers)
    from the bundled agent configs. Raises `BundledConfigMissingError` when no bundled config declares a memory
    surface, a machine-config surface or a main instruction file."""
    rule_dir_names, rule_filename_globs = agent_rule_surface_markers(run)
    documents = tuple(run.rules().bundled_file_type_documents())
    return AgentSurfaceTables(
        memory_dirs=_memory_surface_dirs(documents),
        config_patterns=_config_surface_patterns(documents),
        main_names=agent_main_names(run),
        main_literal_paths=agent_main_literal_paths(run),
        rule_dir_names=rule_dir_names,
        rule_filename_globs=rule_filename_globs,
    )


def _matches_config_surface(config_patterns: tuple[str, ...], path: str) -> bool:
    """True when the lowercased posix path matches a declared machine-config surface pattern.

    The patterns are project-root-relative while the caller holds a path of unknown anchoring
    (project-relative from the formatter, absolute from discovery), so each pattern matches the
    path's trailing segments. A pattern ending in `**` (a whole config directory, e.g.
    `.gemini/extensions/**`) matches any file inside that directory.
    """
    return any(glob_matches(path, pattern) for pattern in config_patterns)


def classify_file(tables: AgentSurfaceTables, filepath: str, root: Path | None = None) -> str:
    """Classify a file path into a surface tag: a config file-type key (`main`, `memory`,
    `skills:<dir>`, `agents:<stem>`, `rules:<stem>`) or a display grouping (`nested`, `config`,
    `file`).

    When ``root`` is given, the main-vs-nested decision compares the file's parent
    against that scan root, so a top-level instruction file classifies as ``main``
    for an ABSOLUTE path too. With ``root`` omitted the legacy path-part heuristic
    (root file has <= 1 parts) applies, which only holds for relative paths.
    """
    p = Path(filepath)
    name = p.name
    parts = p.parts

    # Check structural directories first
    if "skills" in parts and name == "SKILL.md":
        idx = parts.index("skills")
        return f"skills:{parts[idx + 1]}" if idx + 1 < len(parts) - 1 else "skills"
    if "agents" in parts and name.endswith(".md"):
        return f"agents:{p.stem}"
    if "rules" in parts and name.endswith(".md"):
        return f"rules:{p.stem}"

    # Check name-based and directory-based categories
    tag = _classify_by_name(tables, name, parts, p, root)
    return tag if tag else "file"


def _classify_by_name(
    tables: AgentSurfaceTables, name: str, parts: tuple[str, ...], p: Path | None = None, root: Path | None = None
) -> str:
    """Classify by filename or directory membership. Returns empty string if unrecognized."""
    if name in _CONFIG_NAMES:
        return "config"
    if tables.memory_dirs & set(parts):
        return "memory"
    # A declared machine-config surface wins over a main-file name inside it.
    if _matches_config_surface(tables.config_patterns, PurePosixPath(*parts).as_posix().lower()):
        return "config"
    # Case-sensitive — matches discovery (walk_glob) and agent specs.
    # Wrong-case copies (e.g. `agents.md` lowercase) are not instruction files.
    if name in tables.main_names:
        # Files at the project root are `main`; subdirectory copies of the
        # same filename are `nested` (per scope: nested in agent.schema.yml).
        # With a scan `root`, compare parents directly so an ABSOLUTE path
        # (what discovery actually yields) classifies correctly; without it,
        # fall back to the path-part heuristic (a relative `tests/CLAUDE.md`
        # has length 2, a root-level `CLAUDE.md` length 1).
        if root is not None and p is not None:
            try:
                return "main" if safe_resolve(p).parent == safe_resolve(root) else "nested"
            except OSError:
                pass
        return "main" if len(parts) <= 1 else "nested"
    return ""
