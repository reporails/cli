"""Unit tests for caching system — the project-local caches.

Uses tmp_path fixtures.
"""

from __future__ import annotations

import json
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


class TestSlotsNotPersisted:
    """The dev-preview 5-tuple slots are a pipeline-local intermediate — the multi-slot
    head sets them for the same-run atomizer to consume, but neither the daemon cache
    nor the client-side JSON round-trip persists them (their sole downstream reader,
    the on-box conflict detector, is removed)."""

    @pytest.mark.unit
    @pytest.mark.subsys_caching
    def test_cache_dict_round_trip_drops_slot_text(self) -> None:
        # atoms_to_dicts flattens the nested slots via asdict(); the cache round-trip
        # must not carry slot TEXT back — a stale/foreign string on Atom.slots would be
        # worse than dropping it, since nothing downstream reads it anymore. The atom
        # still carried a `slots` object (the head always sets one), so the rehydrated
        # atom keeps a `slots` object too (see TestSlotCoordsPersisted for the
        # fresh-vs-cached symmetry this is the text-half of).
        from reporails_cli.core.mapper.map_cache import atoms_to_dicts, dicts_to_atoms
        from reporails_cli.core.platform.dto.ruleset import Atom, AtomSlots

        atom = Atom(
            line=1,
            text="use tabs",
            kind="excitation",
            charge="DIRECTIVE",
            charge_value=1,
            modality="imperative",
            specificity="named",
            slots=AtomSlots(subject="indentation", predicate="use", object="tabs", scope="in tests"),
        )
        (rt,) = dicts_to_atoms(atoms_to_dicts([atom]))
        assert rt.slots is not None
        assert (rt.slots.subject, rt.slots.predicate, rt.slots.object, rt.slots.scope) == ("", "", "", "")
        # The fields the head actually charges the atom with still round-trip.
        assert (rt.charge, rt.charge_value, rt.modality) == ("DIRECTIVE", 1, "imperative")


class TestSlotCoordsPersisted:
    """The span COORDINATE half of `slots` (token offsets + per-span
    confidence) must survive the atom-cache round-trip, even though the slot TEXT
    stays cli-local-per-run and is dropped (see TestSlotsNotPersisted above)."""

    @pytest.mark.unit
    @pytest.mark.subsys_caching
    def test_cache_dict_round_trip_keeps_span_coords_drops_text(self) -> None:
        from reporails_cli.core.mapper.map_cache import atoms_to_dicts, dicts_to_atoms
        from reporails_cli.core.platform.dto.ruleset import Atom, AtomSlots

        atom = Atom(
            line=1,
            text="use tabs",
            kind="excitation",
            charge="DIRECTIVE",
            charge_value=1,
            modality="imperative",
            specificity="named",
            slots=AtomSlots(
                subject="",
                predicate="use",
                object="tabs",
                scope="in tests",
                predicate_span=(0, 1),
                object_span=(1, 2),
                scope_span=(2, 4),
                predicate_conf=0.91,
                object_conf=0.88,
                scope_conf=0.77,
            ),
        )
        dicts = atoms_to_dicts([atom])
        # The wire-adjacent coordinate half persists on the cache entry ...
        assert dicts[0]["slot_coords"]["predicate_span"] == [0, 1]
        assert dicts[0]["slot_coords"]["object_span"] == [1, 2]
        assert dicts[0]["slot_coords"]["scope_span"] == [2, 4]
        assert dicts[0]["slot_coords"]["predicate_conf"] == pytest.approx(0.91)
        # ... but the dict never carries a "slots" key with slot TEXT on it.
        assert "slots" not in dicts[0]

        (rt,) = dicts_to_atoms(dicts)
        assert rt.slots is not None
        assert rt.slots.predicate_span == (0, 1)
        assert rt.slots.object_span == (1, 2)
        assert rt.slots.scope_span == (2, 4)
        assert rt.slots.predicate_conf == pytest.approx(0.91)
        # Text never rehydrates — it was never written to the cache entry.
        assert rt.slots.subject == ""
        assert rt.slots.predicate == ""
        assert rt.slots.object == ""

    @pytest.mark.unit
    @pytest.mark.subsys_caching
    def test_json_round_trip_keeps_span_coords(self) -> None:
        """The coordinates survive an actual JSON serialize/deserialize (disk shape),
        not just the in-memory dict — a tuple offset round-trips through a JSON list."""
        from reporails_cli.core.mapper.map_cache import atoms_to_dicts, dicts_to_atoms
        from reporails_cli.core.platform.dto.ruleset import Atom, AtomSlots

        atom = Atom(
            line=1,
            text="use tabs",
            kind="excitation",
            charge="DIRECTIVE",
            charge_value=1,
            modality="imperative",
            specificity="named",
            slots=AtomSlots(object="tabs", object_span=(1, 2), object_conf=0.88),
        )
        raw = json.loads(json.dumps(atoms_to_dicts([atom])))
        (rt,) = dicts_to_atoms(raw)
        assert rt.slots.object_span == (1, 2)
        assert rt.slots.object_conf == pytest.approx(0.88)

    @pytest.mark.unit
    @pytest.mark.subsys_caching
    def test_all_default_slots_round_trips_to_all_default_slots(self) -> None:
        """Regression: a fresh atom carrying `AtomSlots()` (no span decoded on any
        axis) used to rehydrate as `slots=None` — the write gated on "any span set",
        so an all-None `AtomSlots` looked indistinguishable from "no slots object at
        all". Fresh and cached must agree: `AtomSlots()` in, `AtomSlots()` back out,
        not `None`."""
        from reporails_cli.core.mapper.map_cache import atoms_to_dicts, dicts_to_atoms
        from reporails_cli.core.platform.dto.ruleset import Atom, AtomSlots

        fresh = Atom(
            line=1,
            text="use tabs",
            kind="excitation",
            charge="DIRECTIVE",
            charge_value=1,
            modality="imperative",
            specificity="named",
            slots=AtomSlots(),
        )
        (cached,) = dicts_to_atoms(atoms_to_dicts([fresh]))
        assert cached.slots is not None
        assert cached.slots == AtomSlots()
        assert cached.slots == fresh.slots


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
