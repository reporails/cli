"""Behavioral tests for `model_store.reload_after_repair`.

`reload_after_repair` wraps every bundled-model load (the sentence embedder,
the two bio-tagger encoders and heads). It must repair the persistent cache
only when the cache itself is provably damaged — a pinned file missing or
failing its sha256 — never for an unrelated load failure such as an
incompatible ONNX Runtime, a missing dependency, or an out-of-memory kill.
Concurrent failures share one repair: a second thread
that fails on the very same damaged file waits for that one repair and
retries its own load, instead of racing a second repair or giving up on a
failure that was fixable; every failure is judged on its own cache state, so
damage that appears later is still repaired.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.mapper import model_fetch, model_manifest, model_store
from reporails_cli.core.platform.config.run_context import RunContext
from tests.fake_models import no_fetch


@pytest.fixture(autouse=True)
def _reset_repair_state(monkeypatch):
    """Every test starts with a clean per-process repair-coordination state.

    `tests/conftest.py` defaults `AILS_MODEL_OFFLINE=1` for the whole suite
    (never hit the network by accident); this module's own offline test sets
    it explicitly, every other test here is about the damaged/not-damaged
    decision and needs the online path.
    """
    monkeypatch.setattr(model_store, "_repair_events", {})
    monkeypatch.setattr(model_store, "_repair_generation", {})
    monkeypatch.setattr(model_store, "_known_sound", {}, raising=False)
    monkeypatch.setattr(model_store, "_known_unrepairable", {}, raising=False)
    monkeypatch.setattr(model_manifest, "in_package_tree_present", lambda: False)
    monkeypatch.delenv("AILS_MODEL_OFFLINE", raising=False)
    monkeypatch.delenv("AILS_OFFLINE", raising=False)


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.module("src/reporails_cli/core/mapper/model_store.py")
def test_offline_surfaces_the_real_error_not_damaged(monkeypatch):
    """With `AILS_MODEL_OFFLINE=1`, a load failure — even one that would
    otherwise be repairable — surfaces as the original error, not a repair
    attempt or a generic "damaged" message; there is nothing to repair with."""
    monkeypatch.setenv("AILS_MODEL_OFFLINE", "1")
    checked = {"called": False}
    monkeypatch.setattr(model_fetch, "cache_damaged", lambda *a, **k: checked.update(called=True) or True)
    repaired = {"called": False}
    monkeypatch.setattr(model_fetch, "repair_cache", lambda *a, **k: repaired.update(called=True))

    def load():
        raise RuntimeError("the real underlying error")

    with pytest.raises(RuntimeError, match="the real underlying error"):
        model_store.reload_after_repair(load, no_fetch, RunContext())

    assert repaired["called"] is False
    assert checked["called"] is False  # short-circuited on offline before even checking


@pytest.fixture
def real_cache(monkeypatch, tmp_path):
    """A one-file model cache on disk with a real pin, and a counter of full-file hashes."""
    import hashlib

    root = tmp_path / "models"
    root.mkdir()
    weights = root / "weights.bin"
    weights.write_bytes(b"good weights")
    monkeypatch.setattr(model_manifest, "cache_models_dir", lambda _run, version=model_manifest.MODEL_VERSION: root)
    monkeypatch.setattr(model_manifest, "REQUIRED_RELPATHS", ("weights.bin",))
    pins = {"weights.bin": hashlib.sha256(b"good weights").hexdigest()}
    monkeypatch.setattr(model_manifest, "FETCH_SHA256", pins)
    monkeypatch.setattr(model_fetch, "cache_models_dir", lambda _run, version=model_manifest.MODEL_VERSION: root)
    monkeypatch.setattr(model_fetch, "REQUIRED_RELPATHS", ("weights.bin",))
    monkeypatch.setattr(model_fetch, "FETCH_SHA256", pins)
    hashed = {"n": 0}
    real_sha = model_fetch._file_sha256

    def counting(path):
        hashed["n"] += 1
        return real_sha(path)

    monkeypatch.setattr(model_fetch, "_file_sha256", counting)
    return weights, hashed


def _fails(message="onnxruntime refused the model"):
    def load():
        raise RuntimeError(message)

    return load


class _Clock:
    """A movable stand-in for the monotonic clock the repair memo reads."""

    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now


@pytest.fixture
def clock(monkeypatch):
    fake = _Clock()
    monkeypatch.setattr(model_store, "time", fake, raising=False)
    return fake


def _damage(weights):
    import os

    stat = weights.stat()
    weights.write_bytes(b"bad  weights")
    os.utime(weights, ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000_000))
