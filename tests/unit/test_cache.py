"""Unit tests for caching system — the project-local caches.

Uses tmp_path fixtures.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.cache.hashing import file_bytes_digest
from reporails_cli.core.platform.config.run_context import RunContext

# ---------------------------------------------------------------------------
# file_bytes_digest
# ---------------------------------------------------------------------------


class TestContentHash:
    @pytest.mark.unit
    @pytest.mark.subsys_caching
    def test_deterministic_hash(self, tmp_path: Path) -> None:
        f = tmp_path / "test.md"
        f.write_text("hello world")
        h1 = file_bytes_digest(f)
        h2 = file_bytes_digest(f)
        assert h1 == h2
        assert h1.startswith("sha256:")
        assert len(h1) == len("sha256:") + 16


def _make_map(text: str = "use x"):
    """Build a minimal RulesetMap for cache round-trip tests."""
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
        text=text,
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


class TestFullMapIdentity:
    """compute_identity must key on the exact input set so a stale map is never served."""

    @pytest.mark.unit
    @pytest.mark.subsys_caching
    def test_identity_changes_on_content_change(self, tmp_path: Path) -> None:
        from reporails_cli.core.mapper.full_map_cache import compute_identity

        a = tmp_path / "a.md"
        a.write_text("original")
        before = compute_identity([a], RunContext(), root=tmp_path)
        a.write_text("edited")
        assert compute_identity([a], RunContext(), root=tmp_path) != before


class TestFullMapCache:
    """Whole-map cache hit must reconstruct the map."""

    @pytest.mark.unit
    @pytest.mark.subsys_caching
    def test_get_corrupt_returns_none(self, tmp_path: Path) -> None:
        from reporails_cli.core.mapper.full_map_cache import FullMapCache

        cache = FullMapCache(tmp_path)
        cache.dir.mkdir(parents=True, exist_ok=True)
        (cache.dir / "bad.json").write_text("{ not valid json")
        assert cache.get("bad") is None
