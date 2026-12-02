"""The map cache keys on the charge-head fingerprint, so a head swap
invalidates cached charges instead of serving stale ones."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.mapper.map_cache import MapCache
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.mapping import CachedFileEntry


def _seed(cache_dir: Path, charge: str) -> None:
    cache = MapCache(cache_dir, RunContext(), charge=charge)
    cache.put("sha256:abc", CachedFileEntry(atoms=[{"text": "x"}]))
    cache.save()
