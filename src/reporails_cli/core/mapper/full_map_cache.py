"""Whole-map identity cache — short-circuits the entire mapper pipeline.

Keyed on the exact input identity: the sorted file set plus each file's
import-expanded, directive-stripped content hash, plus the embedding model and
schema version. On a byte-identical run this returns the finished ``RulesetMap``
directly, skipping daemon resolution and map assembly entirely — a faster path
than the per-file atom cache (`map_cache.py`), which still resolves the daemon
and re-assembles the map from the cached per-file atoms.

On a hit the daemon socket round-trip is skipped and the map is loaded straight off disk.

Cache location: ``<global cache dir>/full-map/<identity>.json``.
Invalidation: any file content change, file added/removed, a different project root, a rules
registry change, or a model / schema / atom-shape / charge change (all fold into the identity
key). Eviction: LRU by mtime when entries exceed cap.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from reporails_cli.core.cache.hashing import content_hash
from reporails_cli.core.cache.removal import remove_stored
from reporails_cli.core.cache.sweep import sweep
from reporails_cli.core.mapper.bio_graphs import multislot_fingerprint
from reporails_cli.core.mapper.imports import expand_imports
from reporails_cli.core.mapper.map_cache import CACHE_VERSION
from reporails_cli.core.mapper.serialize import load_ruleset_map, save_ruleset_map
from reporails_cli.core.platform.dto.cache import Removal
from reporails_cli.core.platform.dto.ruleset import (
    EMBEDDING_MODEL,
    SCHEMA_VERSION,
    RulesetMap,
)
from reporails_cli.core.platform.utils.directives import strip_directives
from reporails_cli.core.platform.utils.file_read import read_file_bytes, read_file_text

if TYPE_CHECKING:
    from reporails_cli.core.platform.config.run_context import RunContext

logger = logging.getLogger(__name__)

_MAX_ENTRIES = 32  # global cache serves all projects; one file per distinct input set


def _expanded_content_hash(path: Path, root: Path, expand_user: Callable[[str], str]) -> str:
    """Hash a file the same way the pipeline does — import-expanded + directive-stripped.

    Matching `_classify_file`'s hash keeps the identity key import-aware: an
    `@path` import changing the expanded content changes the key.
    """

    raw = read_file_text(path, errors="replace")
    return content_hash(strip_directives(expand_imports(raw, path, root, expand_user)))


def _registry_fingerprint(rules_root: Path) -> str:
    """Content hash over the agent-registry configs the mapper classifies files against.

    Every file's ``loading`` / ``scope`` / ``globs`` / ``agent`` is read from the
    ``<agent>/config.yml`` set under `rules_root` — the same glob the mapper's
    registry loader uses. That set is mutable between runs: a rules update swaps the whole
    tree, a config override redirects it, and a package upgrade ships new declarations. So it
    is a mapper INPUT like file content is, and must key the map. Hashed by content (not
    mtime) so re-installing identical rules keeps the cache warm.
    """

    digest = hashlib.sha256()
    try:
        for config_path in sorted(rules_root.glob("*/config.yml")):
            digest.update(config_path.parent.name.encode("utf-8"))
            digest.update(read_file_bytes(config_path))
    except OSError:
        return "unreadable"
    return digest.hexdigest()[:16]


def compute_identity(
    paths: list[Path],
    run: RunContext,
    *,
    root: Path,
    segmentation: str = "legacy",
) -> str:
    """Compute the identity key for a file set. Deterministic in path order + content.

    Folds the per-file atom cache version too: a mapper change that reshapes atoms
    from unchanged inputs (a new atom field) bumps that
    version, and the whole-map entry built from the old atoms must miss with it.

    ``root`` is required, not defaulted: the file-type attribution of every record is
    derived from each path relative to it, so a map built under one root must never be
    served to a run under another. A caller that cannot name its root would be silently
    storing an entry no other caller can safely reuse.
    """

    parts = [
        f"model={EMBEDDING_MODEL}",
        f"schema={SCHEMA_VERSION}",
        f"atoms={CACHE_VERSION}",
        f"segmentation={segmentation}",
        f"root={root}",
        # The registry that decides each file's loading/scope/globs/agent — a rules update
        # must MISS the cached map instead of serving the pre-update classification.
        f"rules={_registry_fingerprint(run.rules_root())}",
        # Fold the charge fingerprint — the same key the per-file cache uses. A re-export
        # with an unchanged atom shape must MISS the whole-map entry rather than serve
        # stale charges.
        f"charge={multislot_fingerprint(run.home().cache_dir)}",
    ]
    for path in sorted(paths, key=str):
        try:
            file_hash = _expanded_content_hash(path, root, run.expand_user)
        except OSError:
            file_hash = "unreadable"
        parts.append(f"{path}\t{file_hash}")
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


class FullMapCache:
    """Disk cache of whole ``RulesetMap`` outputs keyed on input identity."""

    def __init__(self, cache_dir: Path) -> None:
        self.dir = cache_dir / "full-map"

    def _entry_path(self, key: str) -> Path:
        return self.dir / f"{key}.json"

    def get(self, key: str) -> RulesetMap | None:
        """Return the cached map for this identity, or None on miss/corruption."""

        entry = self._entry_path(key)
        if not entry.exists():
            return None
        try:
            ruleset_map = load_ruleset_map(entry)
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            logger.debug("Full-map cache entry unreadable, ignoring", exc_info=True)
            return None
        with contextlib.suppress(OSError):
            entry.touch()  # LRU: mark recently used
        return ruleset_map

    def put(self, key: str, ruleset_map: RulesetMap) -> None:
        """Store the map under this identity and enforce the LRU cap."""

        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            save_ruleset_map(ruleset_map, self._entry_path(key))
        except OSError:
            logger.debug("Full-map cache write failed", exc_info=True)
            return
        self._evict()

    def clear(self) -> list[Removal]:
        """Remove every stored whole map; return what removing the folder did, or nothing."""
        removal = remove_stored(self.dir)
        return [] if removal is None else [removal]

    def _evict(self) -> None:
        """Delete least-recently-used entries beyond the cap."""
        sweep(self.dir.glob("*.json"), max_units=_MAX_ENTRIES)
