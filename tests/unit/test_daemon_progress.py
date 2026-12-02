"""Daemon-path progress channel: the per-harness-element counter must also fire
when the map runs in the background daemon, not only on the in-process fallback.
The daemon streams `{"type":"progress"}` lines ahead of the result line; the
client forwards them to its callback."""

from __future__ import annotations

import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.mapper import daemon_client as dc
from reporails_cli.core.mapper import daemon_server as d
from reporails_cli.core.platform.config.run_context import RunContext
from tests.fake_daemon import FakeDaemonTransport


class _FakeSock:
    """Feeds pre-canned bytes via recv(); records sends; tracks close()."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)
        self.sent: list[bytes] = []
        self.closed = False

    def settimeout(self, _t: float) -> None:
        pass

    def sendall(self, b: bytes) -> None:
        self.sent.append(b)

    def recv(self, _n: int) -> bytes:
        return self._chunks.pop(0) if self._chunks else b""

    def close(self) -> None:
        self.closed = True


# --- adapter: reading the streamed frames ---------------------------------------------


# --- daemon: dispatch + connection handler ------------------------------------


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_dispatch_threads_progress_into_map_handler(monkeypatch) -> None:
    seen: list[str] = []

    def fake_handle(_request, _models, _run, progress=None):
        assert progress is not None
        progress("Mapping agents: 1/3")
        return {"ok": True, "ruleset_map": {}}

    monkeypatch.setattr(d, "_handle_map_ruleset", fake_handle)
    ev = threading.Event()
    ev.set()
    res = d._dispatch({"cmd": "map_ruleset"}, models=object(), new_run=RunContext, warmup_done=ev, progress=seen.append)
    assert seen == ["Mapping agents: 1/3"]
    assert res["ok"]


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_map_via_daemon_survives_a_raising_progress_callback() -> None:
    """A caller callback that raises (e.g. a spinner render error) must not abort
    the stream — progress is best-effort, the map result still returns."""
    from reporails_cli.core.mapper.daemon import code_identity

    def boom(_msg: str) -> None:
        raise RuntimeError("spinner blew up")

    def answer(_request, on_message):
        on_message({"type": "progress", "msg": "Mapping main: 1/1"})
        return {"ok": True, "code": code_identity()}  # no map: the client answers None after the stream

    transport = FakeDaemonTransport(answer=answer)
    assert (
        dc.map_ruleset_via_daemon(
            transport, RunContext().home().daemon_dir, [], Path("/x"), segmentation="legacy", progress=boom
        )
        is None
    )
    assert len(transport.exchanges) == 1  # the callback raised mid-stream and the reply was still read


class _CapturingTransport:
    """Hands the daemon's request handler back to the test instead of serving on a socket."""

    def __init__(self) -> None:
        self.handle = None

    def serve(self, _address, handle, *, idle_timeout) -> None:
        self.handle = handle


@pytest.mark.unit
@pytest.mark.subsys_runtime
@pytest.mark.skipif(sys.platform == "win32", reason="the daemon runs only where processes fork")
def test_an_agent_config_edited_between_map_requests_reaches_the_second(monkeypatch, tmp_path: Path) -> None:
    """Two requests to one daemon map with two runs, so a setting changed between them reaches the second."""
    home = tmp_path / "home"
    framework = tmp_path / "framework"
    config = framework / "rules" / "claude" / "config.yml"
    config.parent.mkdir(parents=True)
    config.write_text("agent: claude\nrules:\n  path_key: paths\n", encoding="utf-8")
    (home / ".reporails").mkdir(parents=True)
    (home / ".reporails" / "config.yml").write_text(f"framework_path: {framework}\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr("reporails_cli.core.platform.config.bootstrap.REPORAILS_HOME", home / ".reporails")
    path_keys: list[object] = []

    def fake_map(run, _paths, **_kwargs):
        path_keys.extend(doc["rules"]["path_key"] for path, doc in run.rules().configs() if path.name == "claude")
        raise RuntimeError("stop")

    monkeypatch.setattr(d, "map_ruleset", fake_map)
    monkeypatch.setattr(d, "_init_daemon_process", lambda _run: None)
    monkeypatch.setattr(
        d, "_start_model_warmup", lambda _fetch, _run: (SimpleNamespace(unload=lambda: None), _set_event())
    )
    monkeypatch.setattr(d, "remove_socket", lambda _run: None)
    monkeypatch.setattr(d, "remove_runtime_files", lambda _run: None)
    transport = _CapturingTransport()
    d.run_daemon(transport, None, RunContext(), RunContext)  # type: ignore[arg-type]
    request = {"cmd": "map_ruleset", "paths": [], "root": str(tmp_path), "segmentation": "structure-aware"}
    transport.handle(request, lambda _msg: None)
    config.write_text("agent: claude\nrules:\n  path_key: file_globs\n", encoding="utf-8")
    transport.handle(request, lambda _msg: None)

    assert path_keys == ["paths", "file_globs"]


def _set_event() -> threading.Event:
    event = threading.Event()
    event.set()
    return event
