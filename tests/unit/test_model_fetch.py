"""Behavioral tests for the runtime model fetch, the resolver, and the ensure step.

The fetch downloads once into a persistent cache and is silent + offline on a
cache hit; a bad host, an HTML interstitial, or a checksum mismatch never leaves
an artifact behind; an incomplete cache repairs itself; the swap is safe under a
concurrent run. The resolver never downloads; `ensure_models_available` is the
one place that does, and `AILS_MODEL_OFFLINE` turns it off.

Network is always mocked — no test here reaches a real host.
"""

from __future__ import annotations

import functools
import hashlib
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from reporails_cli.core.mapper import model_fetch, model_manifest
from reporails_cli.core.mapper.model_manifest import ModelFetchError
from reporails_cli.core.platform.config.run_context import RunContext


class _Resp:
    """An `HttpReply`: the status, the headers and the body in pieces."""

    def __init__(self, status: int, content: bytes = b"", headers: dict | None = None):
        self.status = status
        self.content = content
        self.headers = headers or {"content-type": "application/octet-stream"}

    def header(self, name: str) -> str:
        return self.headers.get(name, "")

    def chunks(self, size: int = 1 << 20):
        for i in range(0, len(self.content), size):
            yield self.content[i : i + size]


class _FakeClient:
    """A fake `HttpGet`: serves per-asset bytes, or a scripted override.

    An override value may be a list of responses, served one per request.
    """

    def __init__(self, *, ok_bytes: bytes = b"MODELBYTES", raiser=None, overrides: dict | None = None):
        self.ok_bytes = ok_bytes
        self._raiser = raiser
        self._overrides = overrides or {}
        self.calls: list[str] = []
        self.headers: dict | None = None

    def body(self, rel: str) -> bytes:
        return self.ok_bytes + model_fetch.asset_name(rel).encode()

    @contextmanager
    def __call__(self, url: str, *, headers, timeout: float, follow_redirects: bool):
        self.headers = dict(headers)
        self.calls.append(url)
        if self._raiser is not None:
            raise self._raiser
        asset = url.rsplit("/", 1)[-1]
        if asset in self._overrides:
            scripted = self._overrides[asset]
            yield scripted.pop(0) if isinstance(scripted, list) else scripted
            return
        yield _Resp(200, content=self.ok_bytes + asset.encode())


_SERVING: dict[str, _FakeClient] = {}


def _served_get(url: str, *, headers, timeout: float, follow_redirects: bool):
    """The `HttpGet` the tests pass in: whichever fake `_use_fake` installed."""
    return _SERVING["client"](url, headers=headers, timeout=timeout, follow_redirects=follow_redirects)


def _use_fake(monkeypatch, client: _FakeClient) -> None:
    """Serve downloads from *client*, with digests pinned to what it serves."""
    monkeypatch.setitem(_SERVING, "client", client)
    pins = {rel: hashlib.sha256(client.body(rel)).hexdigest() for rel in model_fetch.REQUIRED_RELPATHS}
    monkeypatch.setattr(model_fetch, "FETCH_SHA256", pins)
    monkeypatch.setattr(model_manifest, "FETCH_SHA256", pins)


def _cache_at(monkeypatch, root: Path) -> Path:
    monkeypatch.setattr(model_fetch, "cache_models_dir", lambda _run, version=model_fetch.MODEL_VERSION: root)
    monkeypatch.setattr(model_manifest, "cache_models_dir", lambda _run, version=model_manifest.MODEL_VERSION: root)
    return root


def _populate(root: Path) -> None:
    """Create every fetched file under *root* with non-empty dummy bytes."""
    for rel in model_fetch.FETCH_RELPATHS:
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"x" + rel.encode())


# ─── ensure_models_present ────────────────────────────────────────────


# ─── swap safety ──────────────────────────────────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_map
def test_swap_moves_staging_into_place(tmp_path):
    staging = tmp_path / "staging"
    _populate(staging)
    root = tmp_path / "models" / model_fetch.MODEL_VERSION
    root.parent.mkdir(parents=True)

    model_fetch._swap_into_place(staging, root)

    assert model_fetch.models_present(root)
    assert not staging.exists()


@pytest.mark.unit
@pytest.mark.subsys_map
def test_swap_yields_to_concurrent_peer(tmp_path):
    # A peer run populated root first; our staging must be discarded, theirs kept.
    root = tmp_path / "models" / model_fetch.MODEL_VERSION
    _populate(root)
    (root / "two_encoder_contract.json").write_bytes(b"PEER-WON")

    staging = tmp_path / "staging"
    _populate(staging)
    (staging / "two_encoder_contract.json").write_bytes(b"OURS-LOST")

    model_fetch._swap_into_place(staging, root)

    # Peer's copy survives untouched.
    assert (root / "two_encoder_contract.json").read_bytes() == b"PEER-WON"


# ─── URL builder ──────────────────────────────────────────────────────


def _fetch_headers(tmp_path, monkeypatch) -> dict | None:
    """Run a real first fetch against a fake host; return the client headers it used."""
    _cache_at(monkeypatch, tmp_path / "models" / model_fetch.MODEL_VERSION)
    fake = _FakeClient()
    _use_fake(monkeypatch, fake)
    model_fetch.ensure_models_present(_served_get, RunContext())
    return fake.headers


# ─── busy host ────────────────────────────────────────────────────────


# ─── the model-contract sidecar is downloaded and pinned, but not required ─


# ─── repair on a load failure (same-size corruption) ──────────────────


# ─── cache_damaged: the direct on-disk check `reload_after_repair` gates on ─


# ─── repair_cache re-verifies after the lock, skipping an already-fixed set ─


# ─── resolver + ensure step ───────────────────────────────────────────


@pytest.fixture
def _bundled(monkeypatch):
    from reporails_cli.core.mapper import model_store

    monkeypatch.setattr(
        model_manifest, "in_package_tree_present", functools.cache(model_manifest.in_package_tree_present.__wrapped__)
    )
    return model_store


def _no_fetch(*a, **k):
    raise AssertionError("must not download")


@pytest.mark.unit
@pytest.mark.subsys_map
def test_ensure_downloads_when_absent(tmp_path, monkeypatch, _bundled):
    monkeypatch.delenv("AILS_MODEL_OFFLINE", raising=False)
    monkeypatch.delenv("AILS_OFFLINE", raising=False)
    monkeypatch.setattr(model_manifest, "get_bundled_path", lambda: tmp_path / "empty")
    root = _cache_at(monkeypatch, tmp_path / "cache" / "models" / model_fetch.MODEL_VERSION)
    _use_fake(monkeypatch, _FakeClient())

    assert _bundled.ensure_models_available(_served_get, RunContext()) == root
    assert model_fetch.models_present(root)


@pytest.mark.unit
@pytest.mark.subsys_map
def test_ensure_offline_uses_a_model_on_disk(tmp_path, monkeypatch, _bundled):
    monkeypatch.setenv("AILS_MODEL_OFFLINE", "1")
    monkeypatch.setattr(model_manifest, "get_bundled_path", lambda: tmp_path / "empty")
    root = _cache_at(monkeypatch, tmp_path / "cache" / "models" / model_fetch.MODEL_VERSION)
    _populate(root)
    pins = {rel: hashlib.sha256((root / rel).read_bytes()).hexdigest() for rel in model_fetch.REQUIRED_RELPATHS}
    monkeypatch.setattr(model_fetch, "FETCH_SHA256", pins)
    monkeypatch.setattr(model_manifest, "FETCH_SHA256", pins)

    assert _bundled.ensure_models_available(_served_get, RunContext()) == root


# ─── `ails check` entry ───────────────────────────────────────────────


# ─── cross-process lock ───────────────────────────────────────────────


# ─── repair keeps valid files ─────────────────────────────────────────


# ─── old model versions ───────────────────────────────────────────────


# ─── `ails check` fetches only once there is something to map ─────────


def _record_ensure(monkeypatch) -> list[float]:
    """Replace the ensure step with one that records the wall-clock timer left while it runs."""
    import signal

    from reporails_cli.interfaces.cli import check_support as bundled

    seen: list[float] = []

    def _ensure(_fetch, _run):
        seen.append(signal.getitimer(signal.ITIMER_REAL)[0])
        return None

    monkeypatch.setattr(bundled, "ensure_models_available", _ensure)
    monkeypatch.setenv("AILS_CHECK_TIMEOUT_S", "0")  # no alarm left running in the test process
    return seen


@pytest.mark.unit
@pytest.mark.subsys_map
def test_check_on_a_mistyped_path_does_not_fetch_the_model(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from reporails_cli.interfaces.cli.main import app

    seen = _record_ensure(monkeypatch)
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(app, ["check", str(tmp_path / "CLAUDE.mdd")])

    assert result.exit_code == 2
    assert "Path not found" in result.output
    assert seen == []


@pytest.mark.unit
@pytest.mark.subsys_map
def test_check_with_no_instruction_files_does_not_fetch_the_model(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from reporails_cli.interfaces.cli.main import app

    seen = _record_ensure(monkeypatch)
    (tmp_path / "README.md").write_text("# Not an instruction file\n")
    monkeypatch.chdir(tmp_path)

    CliRunner().invoke(app, ["check", str(tmp_path)])

    assert seen == []


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.skipif(__import__("sys").platform == "win32", reason="no SIGALRM timer on Windows")
def test_model_fetch_runs_with_the_check_timer_paused(tmp_path, monkeypatch):
    import signal

    from reporails_cli.interfaces.cli import check_support

    seen = _record_ensure(monkeypatch)
    monkeypatch.setenv("AILS_CHECK_TIMEOUT_S", "600")
    check_support._arm_check_timeout()
    try:
        check_support._ensure_model_or_exit(RunContext())
        left_after = signal.getitimer(signal.ITIMER_REAL)[0]
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)

    assert seen == [0.0]  # no wall-clock limit is running while the model downloads
    assert 0 < left_after <= 600  # and the limit is back afterwards


def _flock_failing_with(monkeypatch, err: int) -> None:
    """Make every exclusive flock fail with *err*, as on a filesystem without file locking."""
    import fcntl

    real = fcntl.flock

    def _flock(fd, op):
        if op & fcntl.LOCK_UN:
            return real(fd, op)
        raise OSError(err, "file locking not available")

    monkeypatch.setattr(fcntl, "flock", _flock)


def _hold_lock_in_thread(lock_path: Path, *, hold_s: float, grow: Path | None = None, grow_every: float = 0.05):
    """Hold the cache lock from a separate lock handle for *hold_s*; optionally grow *grow* every *grow_every* s."""
    import threading

    held = threading.Event()

    def _run():
        holder = model_fetch._file_lock_class()(str(lock_path))
        with holder:
            held.set()
            deadline = time.monotonic() + hold_s
            while time.monotonic() < deadline:
                if grow is not None:
                    with grow.open("ab") as f:
                        f.write(b"x" * 1024)
                time.sleep(grow_every)

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    assert held.wait(timeout=10)
    return t


# ─── GitHub Actions ───────────────────────────────────────────────────


# ─── licence files travel with the model set ──────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.parametrize("name", model_manifest.LICENSE_FILES)
def test_a_missing_licence_file_fails_the_whole_fetch(tmp_path, monkeypatch, name):
    root = _cache_at(monkeypatch, tmp_path / "models" / model_fetch.MODEL_VERSION)
    fake = _FakeClient()
    fake._overrides = {model_fetch.asset_name(name): _Resp(404)}
    _use_fake(monkeypatch, fake)

    with pytest.raises(ModelFetchError, match="HTTP 404"):
        model_fetch.ensure_models_present(_served_get, RunContext())

    assert not root.exists()
