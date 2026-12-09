"""Mutation-killing behavioral tests for core/mapper/full_map_cache.py survivors.

Only the `put` mkdir flags carry an observable contract. The other survivors are
equivalent mutants and are documented rather than decorated:

  - L89 / L103 `logger.debug(..., exc_info=True)`: `True -> False` only changes
    whether a traceback is attached to a debug log line; the `return None` /
    early-return behavior is unchanged — cosmetic logging param, equivalent.
  - L111 `stale.unlink(missing_ok=True)`: `True -> False` matters only if the
    globbed entry vanishes between the glob and the unlink (a concurrent
    delete). In a single-threaded run every globbed file still exists at unlink
    time, so the guard never decides — equivalent.

The real contract: `self.dir.mkdir(parents=True, exist_ok=True)` inside a
try/except OSError. Flipping either flag turns a normal put into a caught
OSError that silently drops the write, so the map never becomes retrievable.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.mapper.full_map_cache import FullMapCache

pytestmark = pytest.mark.module("src/reporails_cli/core/mapper/full_map_cache.py")


def _make_map():
    from reporails_cli.core.platform.dto.ruleset import (
        EMBEDDING_MODEL,
        SCHEMA_VERSION,
        Atom,
        FileRecord,
        RulesetMap,
        RulesetSummary,
    )

    atom = Atom(
        line=1,
        text="use x",
        kind="excitation",
        charge="DIRECTIVE",
        charge_value=1,
        modality="imperative",
        specificity="named",
    )
    return RulesetMap(
        schema_version=SCHEMA_VERSION,
        embedding_model=EMBEDDING_MODEL,
        generated_at="2026-07-06T00:00:00Z",
        files=(FileRecord(path="a.md", content_hash="sha256:abc"),),
        atoms=(atom,),
        summary=RulesetSummary(n_atoms=1, n_charged=1, n_neutral=0),
    )


@pytest.mark.subsys_map
@pytest.mark.unit
@pytest.mark.subsys_caching
def test_put_into_preexisting_cache_dir_persists(tmp_path: Path) -> None:
    cache = FullMapCache(tmp_path)
    cache.dir.mkdir(parents=True)  # dir already exists before the first put
    cache.put("k1", _make_map())
    # `exist_ok=True -> False`: mkdir on an existing dir raises FileExistsError,
    # caught as OSError, so the write is silently dropped and get() misses.
    assert cache.get("k1") is not None
