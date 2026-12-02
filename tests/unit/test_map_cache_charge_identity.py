"""The map cache keys on the charge-head fingerprint, so a head swap
invalidates cached charges instead of serving stale ones."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.mapper.map_cache import MapCache
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.mapping import CachedFileEntry


def _seed(cache_dir: Path, charge: str) -> None:
    cache = MapCache(cache_dir, RunContext(), charge=charge)
    cache.put("sha256:abc", CachedFileEntry(atoms=[{"text": "x"}]))
    cache.save()


@pytest.mark.unit
@pytest.mark.subsys_caching
def test_same_charge_fingerprint_warm_hit(tmp_path: Path) -> None:
    _seed(tmp_path, "111:222")
    cache = MapCache(tmp_path, RunContext(), charge="111:222")
    cache.load()
    assert cache.get("sha256:abc") is not None
    assert cache.size == 1


@pytest.mark.unit
@pytest.mark.subsys_caching
def test_changed_charge_fingerprint_invalidates(tmp_path: Path) -> None:
    # Head swap: same graph, new mtime/size -> new fingerprint.
    _seed(tmp_path, "111:222")
    cache = MapCache(tmp_path, RunContext(), charge="111:999")
    cache.load()
    assert cache.get("sha256:abc") is None
    assert cache.size == 0


@pytest.mark.unit
@pytest.mark.subsys_caching
def test_default_charge_token_round_trips(tmp_path: Path) -> None:
    # A cache written under the default charge token round-trips under that default.
    _seed(tmp_path, "")
    cache = MapCache(tmp_path, RunContext())
    cache.load()
    assert cache.size == 1
