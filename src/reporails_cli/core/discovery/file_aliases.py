"""File-alias map for discovered instruction files.

Collapses instruction files that are the same physical file (symlink → one
inode) or the same content within one directory (a manual AGENTS.md/CLAUDE.md
copy) into a canonical path plus its aliases, and caches the map per project
root so the display layer can render ``name (+alias)`` labels.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from pathlib import Path

from reporails_cli.core.cache.hashing import file_bytes_digest
from reporails_cli.core.discovery.walk import has_symlink_loop, safe_resolve
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.utils.file_read import read_file_bytes

logger = logging.getLogger(__name__)


def has_same_text(first: Path, second: Path) -> bool:
    """True when both files can be read and hold exactly the same bytes; bytes are read only when the sizes match."""
    try:
        return first.stat().st_size == second.stat().st_size and read_file_bytes(first) == read_file_bytes(second)
    except OSError:
        return False


def symlinks_through(path: Path) -> int:
    """How many of `path` and its folders are symlinks; an unreadable one counts as not a link."""
    count = 0
    for spelling in (path, *path.parents):
        try:
            count += spelling.is_symlink()
        except OSError:
            continue
    return count


def spelling_rank(path: Path, root: Path) -> tuple[bool, int, int, Path]:
    """Sort key for the spellings of one resolved file; the smallest is the one kept.

    A spelling inside `root` beats one outside it, then the fewest path parts below `root` (all parts when
    outside), then the fewest symlinks leading through it, then the first in sort order.
    """
    inside = path.is_relative_to(root)
    parts = len(path.relative_to(root).parts) if inside else len(path.parts)
    return (not inside, parts, symlinks_through(path), path)


def _dedupe_symlinks(paths: list[Path], root: Path) -> tuple[list[Path], dict[Path, list[Path]]]:
    """Group paths by `Path.resolve()` and keep one spelling per group.

    The kept spelling is the lowest by `spelling_rank` under `root`: a link nearer the root keeps the
    name over a deeper real file, and between spellings equally deep the one the fewest symlinks lead
    through wins, so a real file beats a link beside it whatever the names. The other spellings are its aliases, sorted.
    Identical path strings inside a group (the same file discovered by multiple
    agents) collapse to one entry — they would otherwise show up as `+self`
    aliases of themselves in the display. A path whose symlinks loop names no file and is dropped.
    """
    by_canonical: dict[Path, list[Path]] = {}
    for p in paths:
        if has_symlink_loop(p):
            logger.warning("Circular symlink detected: %s — file will be skipped", p)
            continue
        by_canonical.setdefault(safe_resolve(p), []).append(p)

    representatives: list[Path] = []
    aliases: dict[Path, list[Path]] = {}
    for group in by_canonical.values():
        unique = sorted(set(group))
        if len(unique) > 1:
            unique.sort(key=lambda spelling: spelling_rank(spelling, root))
            aliases[unique[0]] = sorted(unique[1:])
        representatives.append(unique[0])
    return representatives, aliases


def dedupe_with_aliases(paths: Iterable[Path], root: Path) -> tuple[list[Path], dict[Path, list[Path]]]:
    """Dedupe input paths by canonical resolved path (symlinks → one inode).

    Multi-agent projects often expose the same physical file via several agent
    surfaces — `.claude/skills/` symlinked to `.agents/skills/`. Without dedup
    that file is scanned and scored once per surface, inflating findings.

    Symlinks are safe to collapse at discovery time because they resolve to
    a single physical file and therefore classify identically under every
    agent's file_types. Same-directory content-hash dedup is NOT done here
    because manual AGENTS.md/CLAUDE.md pairs classify under different agents'
    `main` patterns — dropping one would suppress that agent's rules. Display
    handles those via `compute_same_dir_content_aliases` instead.

    Returns (canonical_paths, aliases). `aliases[canonical]` lists the dropped
    spellings that resolve to the same inode as `canonical`; `canonical` is the
    lowest by `spelling_rank` under `root`.
    """
    representatives, aliases = _dedupe_symlinks(list(paths), root)
    return sorted(representatives), aliases


def compute_same_dir_content_aliases(paths: Iterable[Path]) -> dict[Path, list[Path]]:
    """Group paths by (parent_dir, content hash); return alias map.

    Display-time helper for collapsing manually-maintained AGENTS.md/CLAUDE.md
    pairs (and similar) into one visual row without dropping them from
    classification. Restricted to same-directory pairs so two unrelated
    identical files elsewhere in the tree are never merged. Uses
    `cache.hashing.file_bytes_digest` so the truncated SHA-256 keyspace matches every other
    content-keyed cache in the codebase.
    """
    by_parent: dict[Path, list[Path]] = {}
    for p in paths:
        by_parent.setdefault(p.parent, []).append(p)
    aliases: dict[Path, list[Path]] = {}
    for siblings in by_parent.values():
        if len(siblings) < 2:
            continue
        by_hash: dict[str, list[Path]] = {}
        for s in siblings:
            try:
                key = file_bytes_digest(s)
            except OSError:
                key = f"__unhashable__:{s}"
            by_hash.setdefault(key, []).append(s)
        for hash_group in by_hash.values():
            if len(hash_group) < 2:
                continue
            ordered = sorted(hash_group)
            aliases[ordered[0]] = ordered[1:]
    return aliases


def store_alias_cache(run: RunContext, target: Path, aliases: dict[Path, list[Path]]) -> None:
    """Remember aliases on `run`, keyed by the resolved project root."""
    run.aliases[safe_resolve(target)] = aliases


def get_file_aliases(run: RunContext, target: Path) -> dict[Path, list[Path]]:
    """Return the file-alias map produced by the most recent discovery for `target`.

    Maps a canonical instruction-file path (absolute) to the list of duplicate
    paths that share its physical file (symlink) or its content within the
    same directory (manual copy). Display layer queries this to render
    `name (+alias, +alias)` labels for deduplicated entries.
    """
    return run.aliases.get(safe_resolve(target), {})
