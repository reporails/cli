"""Behavioral tests for core/mapper/map_cache.py — the per-content-hash shard store.

The cache stores one small JSON file per content hash under a per-identity subdir
(`<cache_dir>/map-atoms/<identity-digest>/<hash>.json`), so a run reads only the
shards for the files it maps rather than a whole-corpus blob. These tests cover the
shard round-trip, the one-shot migration off the legacy `map-cache.json` monolith,
mtime-LRU eviction, corrupt-shard tolerance, identity-digest separation, and the
concurrent-write race the atomic per-shard write must not reintroduce.
"""

from __future__ import annotations

import json
import multiprocessing as mp
from pathlib import Path

import pytest

from reporails_cli.core.mapper.map_cache import CACHE_VERSION, MapCache
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.mapping import CachedFileEntry
from reporails_cli.core.platform.dto.ruleset import EMBEDDING_MODEL, SCHEMA_VERSION

pytestmark = pytest.mark.module("src/reporails_cli/core/mapper/map_cache.py")


def _shard_dir(cache: MapCache) -> Path:
    return cache._shard_dir


def _concurrent_put_worker(cache_dir_str: str, idx: int, barrier: mp.synchronize.Barrier, rounds: int) -> None:
    """Each round: put a unique entry, then rendezvous so writes land together.

    The failure mode this guards is a race between concurrent shard writes; each
    shard is written to its own `mkstemp` name and `os.replace`d, so unique hashes
    never share a source path.
    """
    cache_dir = Path(cache_dir_str)
    for r in range(rounds):
        cache = MapCache(cache_dir, RunContext())
        cache.load()
        cache.put(f"sha256:worker{idx}-{r}", CachedFileEntry())
        barrier.wait()
        cache.save()


# --- shard round-trip -----------------------------------------------------
# --- fresh cache: save writes nothing -------------------------------------
# --- migration off the legacy monolith ------------------------------------
def _write_monolith(cache_dir: Path, *, entries: dict, model: str = EMBEDDING_MODEL) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    data = {
        "version": CACHE_VERSION,
        "model": model,
        "schema": SCHEMA_VERSION,
        "segmentation": "legacy",
        "charge": "",
        "entries": entries,
    }
    (cache_dir / "map-cache.json").write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.subsys_map
@pytest.mark.unit
@pytest.mark.subsys_caching
def test_migration_identity_mismatch_removes_monolith_and_serves_nothing(tmp_path: Path) -> None:
    _write_monolith(
        tmp_path,
        entries={"sha256:stale": {"atoms": [{"text": "old"}], "last_used": "20240101T000000"}},
        model="some-other-model",  # identity mismatch
    )
    cache = MapCache(tmp_path, RunContext())
    cache.load()
    assert cache.get("sha256:stale") is None
    assert cache.size == 0
    assert not (tmp_path / "map-cache.json").exists()


# --- corrupt shard is tolerated -------------------------------------------
# --- identity-digest separation -------------------------------------------
# --- enforce_cap: mtime-LRU over shard files ------------------------------
# --- save: no-op when nothing is pending ----------------------------------
# --- concurrent shard writes from multiple processes ----------------------
@pytest.mark.subsys_map
@pytest.mark.unit
@pytest.mark.subsys_caching
def test_migration_removes_monolith_on_clean_split(tmp_path: Path) -> None:
    """A clean identity-matched migration splits entries to shards then removes the monolith."""
    cache = MapCache(tmp_path, RunContext())
    _write_monolith(tmp_path, entries={"sha256:a": {"atoms": [{"x": 1}], "last_used": ""}})

    cache.load()

    assert not cache.cache_path.exists(), "monolith not removed after a clean migration"
    reader = MapCache(tmp_path, RunContext())
    reader.load()
    assert reader.get("sha256:a") is not None, "migrated entry not served from its shard"
