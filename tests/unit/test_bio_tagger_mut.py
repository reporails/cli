"""Mutation-kill tests for bio_tagger decode internals.

The span-decode helpers (`_decode_span_axis_runs`, `_charge_runs`, `_assign_span`) are pure numpy —
they take hand-built tag/logit arrays and
return spans, so they are exercised here with synthetic inputs and NO ONNX
model. The availability/fingerprint gates are exercised via monkeypatch.

Each test feeds an input whose correct output a specific injected operator bug
would change, so the assertion reddens when that bug returns.
"""

from __future__ import annotations

import re
from pathlib import Path

import numpy as np
import pytest

from reporails_cli.core.mapper import bio_graphs, bio_tagger, graph_hash
from reporails_cli.core.platform.config.run_context import RunContext
from tests.fake_models import fresh_models

_CHARGE_TAG = {"O": 0, "B-DIR": 1, "I-DIR": 2, "B-REST": 3, "I-REST": 4, "B-NEUT": 5, "I-NEUT": 6}


def _charge_logits(tag_names: list[str]) -> np.ndarray:
    """One-hot charge logits whose per-word argmax is exactly ``tag_names``."""
    arr = np.full((len(tag_names), 7), -5.0, dtype=np.float32)
    for i, t in enumerate(tag_names):
        arr[i, _CHARGE_TAG[t]] = 5.0
    return arr


def _mod_logits(n: int) -> np.ndarray:
    arr = np.full((n, 5), -5.0, dtype=np.float32)
    arr[:, 0] = 5.0  # imperative
    return arr


def _word_spans(text: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in re.finditer(r"\S+", text)]


# ── _decode_span_axis_runs ──────────────────────────────────────────


# ── _charge_runs (charge-BIO atom segmentation) ──────────────────────


# ── _assign_span (span→atom overlap, clip, join + offset rebasing) ────

# words:  0    1    2    3       4       5
_SENT = "aa bb cc beta delta eek"
_SENT_WS = _word_spans(_SENT)


# ── availability / fingerprint gates ────────────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_map
def test_enc_a_repairs_cache_once_and_retries_after_a_corrupted_load(monkeypatch: pytest.MonkeyPatch) -> None:
    """REGRESSION: a same-size corrupted `charge_encoder_encA.onnx` must not
    crash every check forever with a raw ONNX-runtime traceback. `charge_encoders()` repairs
    the persistent cache once (never the in-package dev tree) and retries the load."""
    from reporails_cli.core.mapper import model_fetch, model_manifest, model_store

    models = fresh_models()
    monkeypatch.setattr(model_manifest, "in_package_tree_present", lambda: False)
    monkeypatch.setattr(model_store, "_repair_events", {})
    # tests/conftest.py defaults AILS_MODEL_OFFLINE=1 for the whole suite; this
    # test exercises the online repair path.
    monkeypatch.delenv("AILS_MODEL_OFFLINE", raising=False)
    monkeypatch.delenv("AILS_OFFLINE", raising=False)

    attempts = {"n": 0}

    def flaky_init(self: object, onnx_path: Path, run: RunContext) -> None:
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise RuntimeError("simulated same-size corrupted ONNX load")
        self._session = object()  # type: ignore[attr-defined]
        self._tokenizer = object()  # type: ignore[attr-defined]
        self._needs_token_type_ids = False  # type: ignore[attr-defined]

    monkeypatch.setattr(bio_tagger._BioEncoder, "__init__", flaky_init)
    # The cache really is damaged in this scenario (a same-size corrupted
    # file); tell `reload_after_repair` so without touching a real cache dir.
    monkeypatch.setattr(model_fetch, "cache_damaged", lambda *a, **k: True)
    repaired = {"called": False}
    monkeypatch.setattr(model_fetch, "repair_cache", lambda *a, **k: repaired.update(called=True))

    encoder, _ = models.charge_encoders(RunContext())

    assert repaired["called"] is True
    assert attempts["n"] == 3  # encA: one failing load and one repaired retry; encB: one load; never a repair loop
    assert isinstance(encoder, bio_tagger._BioEncoder)


# ── multislot_fingerprint: must fold ALL graphs, not just the two heads ──


def _seed_fake_model_dir(models_dir: Path) -> None:
    """Lay out the 6 files multislot_fingerprint reads, with cheap fake bytes.

    Mirrors the bundled layout (`bundled/models/`) without copying the real
    multi-hundred-MB weights — the fingerprint is a generic file hasher, so it
    exercises the same code path over small stand-in files.
    """
    (models_dir / "minilm-l6-v2" / "onnx").mkdir(parents=True)
    (models_dir / "charge_encoder_encA.onnx").write_bytes(b"encA-v1")
    (models_dir / "charge_encoder_encB.onnx").write_bytes(b"encB-v1")
    (models_dir / "multislot_head_encA.onnx").write_bytes(b"headA-v1")
    (models_dir / "multislot_head_encB.onnx").write_bytes(b"headB-v1")
    (models_dir / "minilm-l6-v2" / "onnx" / "model.onnx").write_bytes(b"embedder-v1")
    (models_dir / "minilm-l6-v2" / "tokenizer.json").write_text("{}")


@pytest.mark.unit
@pytest.mark.subsys_map
def test_multislot_fingerprint_stable_with_no_change(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Two calls with nothing changed must return the identical fingerprint."""
    fake_models = tmp_path / "models"
    _seed_fake_model_dir(fake_models)
    _use_models_dir(monkeypatch, fake_models)

    fp1 = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    fp2 = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    assert fp1 == fp2


@pytest.mark.unit
@pytest.mark.subsys_map
def test_multislot_fingerprint_changes_when_charge_encoder_a_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Swapping the first encoder's weights (not just the heads) must
    re-key the fingerprint — this is what full_map_cache.compute_identity and
    pipeline._open_map_cache fold into their cache identity."""
    fake_models = tmp_path / "models"
    _seed_fake_model_dir(fake_models)
    _use_models_dir(monkeypatch, fake_models)

    before = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    (fake_models / "charge_encoder_encA.onnx").write_bytes(b"encA-v2-different-weights")
    after = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    assert before != after


@pytest.mark.unit
@pytest.mark.subsys_map
def test_multislot_fingerprint_changes_when_charge_encoder_b_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same as the first encoder, mirrored for the second."""
    fake_models = tmp_path / "models"
    _seed_fake_model_dir(fake_models)
    _use_models_dir(monkeypatch, fake_models)

    before = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    (fake_models / "charge_encoder_encB.onnx").write_bytes(b"encB-v2-different-weights")
    after = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    assert before != after


@pytest.mark.unit
@pytest.mark.subsys_map
def test_multislot_fingerprint_changes_when_tokenizer_changes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The bundled tokenizer changing (a model release that only touches
    `tokenizer.json`) must re-key too — otherwise a tokenizer-only release
    serves stale per-file/whole-map atom caches."""
    fake_models = tmp_path / "models"
    _seed_fake_model_dir(fake_models)
    _use_models_dir(monkeypatch, fake_models)

    before = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    (fake_models / "minilm-l6-v2" / "tokenizer.json").write_text('{"changed": true}')
    after = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    assert before != after


@pytest.mark.unit
@pytest.mark.subsys_map
def test_multislot_fingerprint_ignores_the_contract_sidecar(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The `two_encoder_contract.json` sidecar is no longer fetched, pinned,
    or read by the fingerprint — editing or removing it must not re-key."""
    fake_models = tmp_path / "models"
    _seed_fake_model_dir(fake_models)
    (fake_models / "two_encoder_contract.json").write_text("{}")
    _use_models_dir(monkeypatch, fake_models)

    before = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    (fake_models / "two_encoder_contract.json").write_text('{"changed": true}')
    after = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    assert before == after

    (fake_models / "two_encoder_contract.json").unlink()
    still = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    assert still == before


@pytest.mark.unit
@pytest.mark.subsys_map
def test_multislot_fingerprint_changes_when_embedder_graph_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Swapping the shared embedder graph must re-key the fingerprint, so a fresh
    embedder model never keeps a whole-map cache HIT."""
    fake_models = tmp_path / "models"
    _seed_fake_model_dir(fake_models)
    _use_models_dir(monkeypatch, fake_models)

    before = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    (fake_models / "minilm-l6-v2" / "onnx" / "model.onnx").write_bytes(b"embedder-v2-different-weights")
    after = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    assert before != after


@pytest.mark.unit
@pytest.mark.subsys_map
def test_multislot_fingerprint_changes_when_head_a_changes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Pre-existing coverage preserved: a head swap must still re-key."""
    fake_models = tmp_path / "models"
    _seed_fake_model_dir(fake_models)
    _use_models_dir(monkeypatch, fake_models)

    before = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    (fake_models / "multislot_head_encA.onnx").write_bytes(b"headA-v2-different-weights")
    after = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    assert before != after


# ── content-hash disk sidecar: memoize the hash across processes ──


def _use_models_dir(monkeypatch: pytest.MonkeyPatch, models_dir: Path) -> None:
    """Point every model-path consumer of the tagger at `models_dir`."""
    monkeypatch.setattr(bio_tagger, "get_models_path", lambda _run: models_dir)
    monkeypatch.setattr(bio_graphs, "get_models_path", lambda _run: models_dir)


@pytest.mark.unit
@pytest.mark.subsys_map
def test_fingerprint_sidecar_avoids_rehash_in_a_fresh_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A 'fresh process' (in-memory caches cleared) reads the on-disk sidecar
    a PRIOR process wrote and does not re-hash an unchanged file."""
    from reporails_cli.core.platform.config.bootstrap import get_global_cache_dir

    fake_models = tmp_path / "models"
    _seed_fake_model_dir(fake_models)
    _use_models_dir(monkeypatch, fake_models)

    # First "process": computes and persists the sidecar.
    fp1 = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    assert (get_global_cache_dir() / "fingerprint.json").is_file()
    assert not (fake_models / "fingerprint.json").exists()

    # Second "process": in-memory state gone, sidecar file remains.
    calls: list[Path] = []
    monkeypatch.setattr(graph_hash, "_hash_file_bytes", lambda p: calls.append(p) or "should-not-be-used")

    fp2 = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    assert fp2 == fp1
    assert calls == [], f"re-hashed unchanged files in a 'fresh process': {calls}"


@pytest.mark.unit
@pytest.mark.subsys_map
def test_fingerprint_sidecar_rehashes_a_changed_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A file whose size/mtime moved since the sidecar was written is re-hashed, not trusted stale."""
    fake_models = tmp_path / "models"
    _seed_fake_model_dir(fake_models)
    _use_models_dir(monkeypatch, fake_models)

    fp1 = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)

    (fake_models / "charge_encoder_encA.onnx").write_bytes(b"encA-v2-different-weights")

    fp2 = bio_graphs.multislot_fingerprint(RunContext().home().cache_dir)
    assert fp2 != fp1


@pytest.mark.unit
@pytest.mark.subsys_map
def test_concurrent_cold_graph_hash_does_not_raise(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """REGRESSION: N threads racing a COLD `graph_content_hash` (no sidecar entry yet) must
    not raise and must not lose each other's entries.

    The MCP server dispatches one worker thread per file's pipeline run; each thread's
    fingerprint call reads, extends and rewrites the one sidecar file. Without the lock a
    thread's write overwrites another's entry, or a write lands mid-read.
    """
    import json
    import threading

    fake_models = tmp_path / "models"
    fake_models.mkdir()
    _use_models_dir(monkeypatch, fake_models)
    sidecar_path = fake_models / "fingerprint.json"
    monkeypatch.setattr(graph_hash, "_sidecar_paths", lambda _cache_dir: [sidecar_path])

    n = 12
    paths = []
    for i in range(n):
        p = fake_models / f"cold-{i}.onnx"
        p.write_bytes(f"content-{i}".encode())
        paths.append(p)

    errors: list[BaseException] = []
    barrier = threading.Barrier(n)

    def worker(path: Path) -> None:
        barrier.wait()
        try:
            graph_hash.graph_content_hash(path, RunContext().home().cache_dir)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(p,)) for p in paths]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"concurrent cold graph-hash raised: {errors!r}"
    assert set(json.loads(sidecar_path.read_text(encoding="utf-8"))) == {str(p) for p in paths}


# ── model-path guards (real bundled ONNX; skipped when absent) ───────
