"""SEAM tests for `core/pipeline/mapping.py` — the shared daemon-resolution + whole-map-cache head.

Pins two behaviours:

  - the whole-map cache lookup must short-circuit BEFORE any daemon resolution
    (a cache hit never touches `ensure_daemon`), and a caller that passes no `new_daemon_run`
    (the MCP server, which must never fork from inside a multi-threaded asyncio process)
    must never call `ensure_daemon`/`start_daemon` -- it only attaches to an already-running
    daemon or maps in-process.
  - an in-process mapper failure logs its warning through the real logging
    handler chain and returns `None` -- no longer swallowed behind a swapped `sys.stderr`.

No shape-only tests -- every test drives a real branch of `map_instruction_files` /
`_resolve_daemon` / `_map_via_daemon_or_process` / `_map_in_process`.
"""

from __future__ import annotations

import dataclasses
import logging
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.discovery.exclusions import parse_run_exclusions, with_named
from reporails_cli.core.pipeline import mapping
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import MapStamp
from reporails_cli.core.platform.dto.ruleset import RulesetMap
from tests.fake_daemon import FakeDaemonTransport
from tests.fake_models import no_fetch, no_models

pytestmark = [pytest.mark.unit, pytest.mark.subsys_map]


def _fake_cache_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the run's cache folder at a fixed fake one."""
    real = RunContext.home
    monkeypatch.setattr(
        RunContext, "home", lambda self: dataclasses.replace(real(self), cache_dir=Path("/tmp/fake-cache"))
    )


def _ruleset_map(tag: str) -> RulesetMap:
    """A real, minimal `RulesetMap`; `tag` makes each arm's instance distinct (compare with `is`)."""
    return RulesetMap(schema_version="1", embedding_model="m", generated_at=tag, files=(), atoms=())


CACHED_MAP = _ruleset_map("cached")
IN_PROCESS_MAP = _ruleset_map("in-process")
DAEMON_MAP = _ruleset_map("daemon")
FALLBACK_MAP = _ruleset_map("fallback")
MAP_RESULT = _ruleset_map("result")


class _FakeFullMapCache:
    """Stand-in for `FullMapCache` -- records calls, returns a canned hit/miss."""

    def __init__(self, cache_dir: Path, *, hit: object = None) -> None:
        self.cache_dir = cache_dir
        self.hit = hit
        self.put_calls: list[tuple[str, object]] = []

    def get(self, key: str) -> object:
        return self.hit

    def put(self, key: str, value: object) -> None:
        self.put_calls.append((key, value))


def _patch_config_and_cache(monkeypatch, *, cache_hit: object = None) -> None:
    _fake_cache_dir(monkeypatch)
    monkeypatch.setattr(
        "reporails_cli.core.pipeline.mapping.FullMapCache",
        lambda cache_dir: _FakeFullMapCache(cache_dir, hit=cache_hit),
    )
    monkeypatch.setattr("reporails_cli.core.pipeline.mapping.compute_identity", lambda *_a, **_k: "IDENTITY")


def _boom(*_a: object, **_k: object) -> None:
    raise AssertionError("this daemon-spawning entrypoint must not be called on this path")


# A daemon left by an older version: one from before the reply carried its code, or a lower version.
_OLDER = [{"ok": True, "pid": 1, "warm": True}, {"ok": True, "pid": 7, "code": "0.0.1+map1"}]
_NEWER = {"ok": True, "code": "999.0.0+map999"}


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.parametrize("pong", _OLDER)
def test_cli_path_replaces_a_daemon_left_by_an_older_version(monkeypatch, pong):
    """After an upgrade the old daemon still holds the socket; the check stops it and starts
    this version's instead of mapping cold on every run while the old one stays up."""
    from reporails_cli.core.mapper import daemon_client
    from reporails_cli.core.mapper.daemon_client import DaemonStatus

    running = [True]
    calls: list[str] = []
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.is_daemon_running", lambda _run: running[-1])

    def _retire(_t: object, _run: object, pid: object) -> bool:
        calls.append(f"retire {pid}")
        running.append(False)
        return True

    def _start(_t: object, _fetch: object, _run: object, _prepare: object) -> int:
        calls.append("start")
        running.append(True)
        return 2

    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.retire_daemon", _retire)
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.start_daemon", _start)
    pongs = iter([pong])
    monkeypatch.setattr(daemon_client, "ping", lambda _t, _run: next(pongs, {"ok": True}))

    assert (
        daemon_client.ensure_daemon(FakeDaemonTransport(), no_fetch, RunContext().home().daemon_dir, RunContext)
        == DaemonStatus.STARTED
    )
    assert calls == [f"retire {pong.get('pid')}", "start"]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_cli_path_leaves_an_older_daemon_that_does_not_exit(monkeypatch):
    """A leftover daemon too busy to take the shutdown keeps running; the check maps in-process
    rather than starting a second daemon beside it."""
    from reporails_cli.core.mapper import daemon_client
    from reporails_cli.core.mapper.daemon_client import DaemonStatus

    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.is_daemon_running", lambda _run: True)
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.retire_daemon", lambda _t, _run, _pid: False)
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.daemon_pid", lambda _run: _OLDER[0]["pid"])
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.start_daemon", _boom)
    monkeypatch.setattr(daemon_client, "ping", lambda _t, _run: _OLDER[0])

    assert (
        daemon_client.ensure_daemon(FakeDaemonTransport(), no_fetch, RunContext().home().daemon_dir, RunContext)
        == DaemonStatus.UNAVAILABLE
    )


@pytest.mark.unit
@pytest.mark.subsys_map
def test_cli_path_attaches_when_a_check_beside_it_already_replaced_the_older_daemon(monkeypatch):
    """Two checks right after an upgrade: the other one retired the old daemon and started this
    version's, so this one attaches to it instead of mapping cold."""
    from reporails_cli.core.mapper import daemon_client
    from reporails_cli.core.mapper.daemon_client import DaemonStatus

    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.is_daemon_running", lambda _run: True)
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.retire_daemon", lambda _t, _run, _pid: False)
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.daemon_pid", lambda _run: 999)
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.start_daemon", lambda _t, _f, _r, _p: 999)
    pongs = iter([_OLDER[0]])
    monkeypatch.setattr(daemon_client, "ping", lambda _t, _run: next(pongs, {"ok": True}))

    assert (
        daemon_client.ensure_daemon(FakeDaemonTransport(), no_fetch, RunContext().home().daemon_dir, RunContext)
        == DaemonStatus.STARTED
    )


@pytest.mark.unit
@pytest.mark.subsys_map
def test_cli_path_leaves_a_newer_version_s_daemon_to_that_version(monkeypatch):
    from reporails_cli.core.mapper import daemon_client
    from reporails_cli.core.mapper.daemon_client import DaemonStatus

    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.is_daemon_running", lambda _run: True)
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.retire_daemon", _boom)
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.start_daemon", _boom)
    monkeypatch.setattr(daemon_client, "ping", lambda _t, _run: _NEWER)

    assert (
        daemon_client.ensure_daemon(FakeDaemonTransport(), no_fetch, RunContext().home().daemon_dir, RunContext)
        == DaemonStatus.UNAVAILABLE
    )


@pytest.mark.unit
@pytest.mark.subsys_map
def test_cli_path_queues_on_a_daemon_too_busy_to_answer_the_ping(monkeypatch):
    """A daemon mapping a large project serves one connection at a time and misses the ping;
    the check waits for it rather than loading a second copy of the models."""
    from reporails_cli.core.mapper import daemon_client
    from reporails_cli.core.mapper.daemon_client import DaemonStatus

    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.is_daemon_running", lambda _run: True)
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.start_daemon", _boom)
    monkeypatch.setattr(daemon_client, "ping", lambda _t, _run: None)

    assert (
        daemon_client.ensure_daemon(FakeDaemonTransport(), no_fetch, RunContext().home().daemon_dir, RunContext)
        == DaemonStatus.ATTACHED
    )


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.parametrize("code", [None, "0.0.1+map1"])
def test_a_map_from_a_daemon_running_other_code_is_refused(monkeypatch, code):
    """Attached while busy, a daemon left by another version still maps with its own code: its
    map is refused, and the caller maps in-process."""
    from reporails_cli.core.mapper import daemon_client

    reply = {"ok": True, "ruleset_map": {}} | ({"code": code} if code else {})

    assert (
        daemon_client.map_ruleset_via_daemon(
            FakeDaemonTransport(reply),
            RunContext().home().daemon_dir,
            [Path("/proj/CLAUDE.md")],
            Path("/proj"),
            segmentation="legacy",
        )
        is None
    )


@pytest.mark.unit
@pytest.mark.subsys_map
def test_daemon_ping_reports_the_code_it_maps_with() -> None:
    import threading

    from reporails_cli.core.mapper.daemon import code_identity
    from reporails_cli.core.mapper.daemon_server import _dispatch

    pong = _dispatch({"cmd": "ping"}, None, RunContext, threading.Event())
    assert pong["code"] == code_identity()
    assert code_identity().endswith(
        f"+map{__import__('reporails_cli.core.mapper.map_cache', fromlist=['x']).CACHE_VERSION}"
    )


@pytest.mark.unit
@pytest.mark.subsys_map
def test_in_process_mapper_raises_returns_none_and_warns(monkeypatch, caplog):
    """An in-process mapper failure (ImportError/RuntimeError) returns `None` and the warning
    reaches the real logging handler chain -- not swallowed behind a stderr swap."""
    monkeypatch.setattr("reporails_cli.core.mapper.pipeline.map_ruleset", _boom_runtime)
    _fake_cache_dir(monkeypatch)

    with caplog.at_level(logging.WARNING, logger="reporails_cli.core.pipeline.mapping"):
        result = mapping._map_in_process(RunContext(), [Path("/proj/CLAUDE.md")], Path("/proj"), "legacy", no_models())

    assert result is None
    assert any("In-process mapper unavailable" in r.message for r in caplog.records)


@pytest.mark.unit
@pytest.mark.subsys_map
def test_in_process_mapper_warning_never_repeats_exception_text(monkeypatch, caplog):
    """The WARNING-level line never repeats the raised exception's own text: the mapper's
    unavailability messages can name a maintainer-only script that does not ship in the
    wheel/sdist; the full exception still reaches DEBUG for a `-v`/log diagnosis."""

    def _boom_leaky(*_a: object, **_k: object) -> None:
        raise RuntimeError("Run `uv run python scripts/fetch_bundled_model.py` to populate it.")

    monkeypatch.setattr("reporails_cli.core.mapper.pipeline.map_ruleset", _boom_leaky)
    _fake_cache_dir(monkeypatch)

    with caplog.at_level(logging.DEBUG, logger="reporails_cli.core.pipeline.mapping"):
        result = mapping._map_in_process(RunContext(), [Path("/proj/CLAUDE.md")], Path("/proj"), "legacy", no_models())

    assert result is None
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    debugs = [r for r in caplog.records if r.levelno == logging.DEBUG]
    assert warnings and all("fetch_bundled_model.py" not in r.message for r in warnings)
    assert any("fetch_bundled_model.py" in r.message for r in debugs)


def _boom_runtime(*_a: object, **_k: object) -> None:
    raise RuntimeError("boom")


@pytest.mark.unit
@pytest.mark.subsys_map
def test_in_process_mapper_restores_logger_levels_after_success(monkeypatch):
    """A successful in-process map restores the quieted loggers' original levels afterward."""
    quieted_logger = logging.getLogger("sentence_transformers")
    quieted_logger.setLevel(logging.DEBUG)

    monkeypatch.setattr("reporails_cli.core.mapper.pipeline.map_ruleset", lambda *_a, **_k: MAP_RESULT)
    _fake_cache_dir(monkeypatch)

    result = mapping._map_in_process(RunContext(), [Path("/proj/CLAUDE.md")], Path("/proj"), "legacy", no_models())

    assert result is MAP_RESULT
    assert quieted_logger.level == logging.DEBUG


def _capture_in_process_map(monkeypatch, sink: dict) -> None:
    """Stand in for the real in-process `map_ruleset`, recording the kwargs it was handed."""

    def _capture(_run: object, paths: list[Path], **kwargs: object) -> str:
        sink["paths"] = list(paths)
        sink.update(kwargs)
        return IN_PROCESS_MAP

    monkeypatch.setattr("reporails_cli.core.mapper.pipeline.map_ruleset", _capture)
    _fake_cache_dir(monkeypatch)


@pytest.mark.unit
@pytest.mark.subsys_map
def test_daemon_and_in_process_arms_receive_the_same_root(monkeypatch):
    """Both mapping entry points are handed the same project root for the same call.

    The daemon arm sends `root` on the wire (`map_ruleset_via_daemon(paths, root)`); the
    in-process arm must pass the identical value as `map_ruleset(root=..., models=no_models())`. Any divergence
    means the two surfaces classify the same project differently.
    """
    target = Path("/proj")
    files = [target / ".cursor/rules/style.mdc", target / "CLAUDE.md"]

    _patch_config_and_cache(monkeypatch, cache_hit=None)
    daemon_roots: list[Path] = []

    def _via_daemon(
        _transport: object, _run: object, paths: list[Path], root: Path, segmentation: str, progress=None
    ) -> str:
        daemon_roots.append(root)
        return DAEMON_MAP

    from reporails_cli.core.mapper.daemon import code_identity

    monkeypatch.setattr("reporails_cli.core.pipeline.mapping.is_daemon_running", lambda _run: True)
    monkeypatch.setattr(
        "reporails_cli.core.pipeline.mapping.ping", lambda _t, _run: {"ok": True, "code": code_identity()}
    )
    monkeypatch.setattr("reporails_cli.core.pipeline.mapping.map_ruleset_via_daemon", _via_daemon)
    assert (
        mapping.map_instruction_files(
            RunContext(),
            target,
            files,
            daemon=FakeDaemonTransport(),
            models=no_models(),
            stamp=MapStamp(),
        )
        is DAEMON_MAP
    )

    monkeypatch.setattr("reporails_cli.core.pipeline.mapping.is_daemon_running", lambda _run: False)
    seen: dict = {}
    _capture_in_process_map(monkeypatch, seen)
    assert (
        mapping.map_instruction_files(
            RunContext(),
            target,
            files,
            daemon=FakeDaemonTransport(),
            models=no_models(),
            stamp=MapStamp(),
        )
        is IN_PROCESS_MAP
    )

    assert daemon_roots == [target]
    assert seen["root"] == daemon_roots[0]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_retire_daemon_leaves_a_daemon_started_since_the_ping(monkeypatch, tmp_path):
    """The daemon that answered the ping has been replaced already: the one now holding the
    daemon files is not the one to stop."""
    from reporails_cli.core.mapper import daemon

    monkeypatch.setattr(daemon.sys, "platform", "linux")
    (tmp_path / "mapper.pid").write_text("200")
    monkeypatch.setattr(daemon, "pid_path", lambda _run: tmp_path / "mapper.pid")
    transport = FakeDaemonTransport({"ok": True})

    assert daemon.retire_daemon(transport, RunContext().home().daemon_dir, 100) is False
    assert transport.exchanges == []  # the daemon now holding the files was never asked


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.skipif(sys.platform == "win32", reason="the mapper daemon socket is POSIX-only")
def test_retire_daemon_waits_for_the_answering_daemon_to_exit(monkeypatch, tmp_path):
    from reporails_cli.core.mapper import daemon

    alive = iter([None, None])

    def _kill(pid, sig):
        assert (pid, sig) == (100, 0)
        if next(alive, "gone") == "gone":
            raise ProcessLookupError

    monkeypatch.setattr(daemon.sys, "platform", "linux")
    (tmp_path / "mapper.pid").write_text("100")
    monkeypatch.setattr(daemon, "pid_path", lambda _run: tmp_path / "mapper.pid")
    monkeypatch.setattr(daemon, "socket_path", lambda _run: tmp_path / "mapper.sock")
    monkeypatch.setattr(daemon.os, "kill", _kill)
    monkeypatch.setattr(daemon.time, "sleep", lambda _s: None)

    transport = FakeDaemonTransport({"ok": True})

    assert daemon.retire_daemon(transport, RunContext().home().daemon_dir, 100) is True
    assert transport.exchanges == [(tmp_path / "mapper.sock", {"cmd": "shutdown"})]


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.parametrize(
    ("pong", "retired", "says", "started"),
    [
        (None, False, "Daemon already running.", False),  # busy with a map
        (_OLDER[1], True, "Stopped the daemon left by an older version", True),
        (_NEWER, False, "A newer version's daemon is running", False),
    ],
)
def test_daemon_start_reports_whose_daemon_holds_the_socket(monkeypatch, pong, retired, says, started):
    """`ails daemon start` calls a daemon "already running" only when it runs this version's code."""
    from typer.testing import CliRunner

    from reporails_cli.interfaces.cli.daemon_cmd import daemon_app

    running = [True]
    starts: list[bool] = []
    monkeypatch.setattr("reporails_cli.core.mapper.daemon.is_daemon_running", lambda _run: running[-1])
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.ping", lambda _t, _run: pong)
    monkeypatch.setattr(
        "reporails_cli.core.mapper.daemon.retire_daemon", lambda _t, _run, _pid: bool(running.append(False)) or retired
    )

    def _start(_t: object, _fetch: object, _run: object, _prepare: object) -> int:
        starts.append(True)
        running.append(True)
        return 3

    monkeypatch.setattr("reporails_cli.core.mapper.daemon.start_daemon", _start)

    result = CliRunner().invoke(daemon_app, ["start"])

    assert says in result.output
    assert bool(starts) is started


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.parametrize(
    ("pong", "says"),
    [
        (_OLDER[0], "left by an older version of ails; the next check replaces it"),
        (_OLDER[1], "version 0.0.1, left by an older version of ails; the next check replaces it"),
        (_NEWER, "version 999.0.0, a newer version's daemon; this version checks without it"),
        (
            {"ok": True, "pid": 9, "code": "unknown+map5"},
            "an unrecognized version's daemon; this version checks without it",
        ),
    ],
)
def test_daemon_status_says_whose_daemon_is_running(monkeypatch, pong, says):
    """`ails daemon status` names the daemon's version and whether this version uses it."""
    from typer.testing import CliRunner

    from reporails_cli.interfaces.cli.daemon_cmd import daemon_app

    monkeypatch.setattr("reporails_cli.core.mapper.daemon.is_daemon_running", lambda _run: True)
    monkeypatch.setattr("reporails_cli.core.mapper.daemon_client.ping", lambda _t, _run: pong)

    result = CliRunner().invoke(daemon_app, ["status"])

    assert says in " ".join(result.output.split())


# ── stamp_file_agents: attribute a cross-read file to its owner ──


def _ruleset_map_with_agent(path: str, agent: str) -> object:
    from reporails_cli.core.platform.dto.ruleset import FileRecord, RulesetMap

    return RulesetMap(
        schema_version="1",
        embedding_model="m",
        generated_at="now",
        files=(FileRecord(path=path, content_hash="sha256:a", agent=agent, type="main"),),
        atoms=(),
    )


def _detected(agent_id: str, instruction_files: list[str]) -> SimpleNamespace:
    return SimpleNamespace(
        agent_type=SimpleNamespace(id=agent_id),
        instruction_files=[Path(p) for p in instruction_files],
        rule_files=[],
        config_files=[],
    )


@pytest.mark.unit
@pytest.mark.subsys_map
def test_stamp_file_agents_corrects_shared_marker_misattribution():
    """A shared marker (`AGENTS.md`) the mapper's own registry match ties-broke to the wrong
    agent (Antigravity, by registry declaration order) is corrected to discovery's real,
    resolved owner (Codex): a cross-read file is attributed to the agent that owns it."""
    ruleset_map = _ruleset_map_with_agent("/proj/AGENTS.md", "antigravity")
    codex = _detected("codex", ["/proj/AGENTS.md"])

    mapping.stamp_file_agents(ruleset_map.files, [codex], Path("/proj"))

    assert ruleset_map.files[0].agent == "codex"


@pytest.mark.unit
@pytest.mark.subsys_map
def test_stamp_file_agents_noop_without_filtered_agents():
    """No `filtered_agents` -- nothing to stamp from -- leaves every record untouched."""
    ruleset_map = _ruleset_map_with_agent("/proj/AGENTS.md", "antigravity")

    mapping.stamp_file_agents(ruleset_map.files, None, Path("/proj"))

    assert ruleset_map.files[0].agent == "antigravity"


@pytest.mark.unit
@pytest.mark.subsys_map
def test_stamp_file_agents_leaves_unclaimed_records_alone():
    """A record whose path no `filtered_agents` entry claims is left as the mapper found it --
    the stamp only ever narrows attribution to a file discovery actually assigned."""
    ruleset_map = _ruleset_map_with_agent("/proj/other.md", "antigravity")
    codex = _detected("codex", ["/proj/AGENTS.md"])

    mapping.stamp_file_agents(ruleset_map.files, [codex], Path("/proj"))

    assert ruleset_map.files[0].agent == "antigravity"


@pytest.mark.unit
@pytest.mark.subsys_map
def test_resolve_agent_filters_keeps_generic_scope_when_nothing_distinctive_detected():
    """Regression: a plain project with no agent-specific marker at all
    (a root `AGENTS.md` and nothing else -- `detect_agents` returns only the `generic`
    entry) must still discover its own instruction files. The auto-detect branch's
    `[a for a in all_detected if a.agent_type.id != "generic"]` line drops `generic`
    unconditionally, so when `generic` is the ONLY detected entry, `filtered` came back
    empty and `get_all_instruction_files(RunContext(), target, agents=filtered)` found nothing --
    the whole-project scan silently scored zero files instead of running core rules on
    the one file it has: this must fall back to the detected set, not to an empty
    scope."""
    generic = _detected("generic", ["/proj/AGENTS.md"])

    effective, _assumed, mixed, filtered = mapping.resolve_agent_filters(
        RunContext(), "", [generic], Path("/proj"), None, named_as_given=()
    )

    assert [d.agent_type.id for d in filtered] == ["generic"]
    assert effective == "generic"
    assert not mixed


@pytest.mark.unit
@pytest.mark.subsys_map
def test_resolve_agent_filters_keeps_generics_own_files_beside_a_named_agent():
    """A project with its own `CLAUDE.md` alongside a root `AGENTS.md` keeps `generic` in the
    discovery scope: `AGENTS.md` is the shared standard's own file, and no other detected agent
    need read it for it to be checked (it runs the core rule set)."""
    claude = _detected("claude", ["/proj/CLAUDE.md"])
    generic = _detected("generic", ["/proj/AGENTS.md"])

    _, _, _, filtered = mapping.resolve_agent_filters(
        RunContext(), "", [claude, generic], Path("/proj"), None, named_as_given=()
    )

    assert [d.agent_type.id for d in filtered] == ["claude", "generic"]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_daemon_status_of_this_version_s_daemon(monkeypatch):
    from typer.testing import CliRunner

    from reporails_cli.core.mapper.daemon import code_identity
    from reporails_cli.interfaces.cli.daemon_cmd import daemon_app

    monkeypatch.setattr("reporails_cli.core.mapper.daemon.is_daemon_running", lambda _run: True)
    monkeypatch.setattr(
        "reporails_cli.core.mapper.daemon_client.ping", lambda _t, _run: {"ok": True, "pid": 5, "code": code_identity()}
    )

    result = CliRunner().invoke(daemon_app, ["status"])

    version = code_identity().rpartition("+map")[0]
    assert f"running (PID 5, version {version})" in " ".join(result.output.split())
    assert "older" not in result.output and "newer" not in result.output


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_daemon_status_help_carries_no_undocumented_path_argument() -> None:
    """`ails daemon status --help` used to show a bare `[PATH]` in its Usage line — the
    deprecated, always-ignored positional carried over from the old per-project daemon —
    with no Arguments section explaining it. The daemon is global now; the dead argument
    is gone, not just hidden."""
    from typer.testing import CliRunner

    from reporails_cli.interfaces.cli.daemon_cmd import daemon_app

    result = CliRunner().invoke(daemon_app, ["status", "--help"])

    assert result.exit_code == 0
    assert "[PATH]" not in result.output
    assert "[OPTIONS]" in result.output


# ---------------------------------------------------------------------------
# One map at a time per process
# ---------------------------------------------------------------------------


def _real_cache_project(monkeypatch, tmp_path: Path) -> Path:
    project = tmp_path / "proj"
    project.mkdir()
    (project / "CLAUDE.md").write_text("# Project\n\nRun the tests.\n", encoding="utf-8")
    _real_home = RunContext.home
    monkeypatch.setattr(
        RunContext, "home", lambda self: dataclasses.replace(_real_home(self), cache_dir=tmp_path / "cache")
    )
    monkeypatch.setattr(
        "reporails_cli.core.pipeline.mapping._resolve_daemon",
        lambda *_a, **_k: mapping.DaemonStatus.UNAVAILABLE,
    )
    return project


def _slow_counting_map(monkeypatch, calls: list[int]) -> None:
    import time

    def slow_map(*_a: object, **_k: object) -> RulesetMap:
        calls.append(1)
        time.sleep(0.3)
        return _ruleset_map("slow")

    monkeypatch.setattr("reporails_cli.core.pipeline.mapping._map_via_daemon_or_process", slow_map)


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.parametrize(("agent", "other_added"), [("claude", False), ("", True)])
def test_explicit_agent_places_no_file_another_agent_owns(tmp_path, agent, other_added):
    """A named file inside a left-out folder that another agent lists is placed under that agent
    only when no agent was asked for; an explicit run never gains the other agent."""
    from reporails_cli.core.discovery.agents import get_known_agents
    from reporails_cli.core.platform.dto.discovery import DetectedAgent

    known = get_known_agents(RunContext())
    cursor_file = tmp_path / "ext" / ".cursor" / "rules" / "r.mdc"
    cursor_file.parent.mkdir(parents=True)
    cursor_file.write_text("- Use uv.\n", encoding="utf-8")
    claude_md = tmp_path / "CLAUDE.md"
    claude_md.write_text("# P\n", encoding="utf-8")
    detected = [
        DetectedAgent(known["claude"], [claude_md], [], []),
        DetectedAgent(known["cursor"], [], [], [cursor_file]),
    ]
    exclusions = with_named(parse_run_exclusions(tmp_path, ["ext"], ()), [cursor_file])

    _, _, _, filtered = mapping.resolve_agent_filters(
        RunContext(), agent, detected, tmp_path, exclusions, named_as_given=()
    )

    ids = [d.agent_type.id for d in filtered]
    assert ("cursor" in ids) is other_added
    placed = [f for d in filtered for f in (*d.instruction_files, *d.rule_files, *d.config_files)]
    assert (cursor_file in placed) is other_added


def _unlisted_named_case(tmp_path, folder, rel):
    """A claude-only detection (the named file is not listed) and exclusions leaving out `folder`."""
    from reporails_cli.core.discovery.agents import get_known_agents
    from reporails_cli.core.platform.dto.discovery import DetectedAgent

    named = tmp_path / rel
    named.parent.mkdir(parents=True)
    named.write_text("- Use uv.\n", encoding="utf-8")
    claude_md = tmp_path / "CLAUDE.md"
    claude_md.write_text("# P\n", encoding="utf-8")
    detected = [DetectedAgent(get_known_agents(RunContext())["claude"], [claude_md], [], [])]
    return named, detected, with_named(parse_run_exclusions(tmp_path, [folder], ()), [named])


@pytest.mark.unit
@pytest.mark.subsys_map
def test_explicit_agent_skips_an_unlisted_file_its_types_do_not_classify(tmp_path):
    """A cursor file the config left out of detection is not placed under an explicit claude run."""
    named, detected, exclusions = _unlisted_named_case(tmp_path, "rules", ".cursor/rules/a.mdc")
    _, _, _, filtered = mapping.resolve_agent_filters(
        RunContext(), "claude", detected, tmp_path, exclusions, named_as_given=()
    )
    placed = [f for d in filtered for f in (*d.instruction_files, *d.rule_files, *d.config_files)]
    assert named not in placed


@pytest.mark.unit
@pytest.mark.subsys_map
def test_explicit_agent_places_an_unlisted_file_its_types_classify(tmp_path):
    named, detected, exclusions = _unlisted_named_case(tmp_path, "rules", ".claude/rules/x.md")
    _, _, _, filtered = mapping.resolve_agent_filters(
        RunContext(), "claude", detected, tmp_path, exclusions, named_as_given=()
    )
    claude = next(d for d in filtered if d.agent_type.id == "claude")
    assert named in claude.rule_files


@pytest.mark.unit
@pytest.mark.subsys_map
def test_without_an_explicit_agent_an_unclassified_unlisted_file_is_an_instruction_file(tmp_path):
    named, detected, exclusions = _unlisted_named_case(tmp_path, "rules", ".cursor/rules/a.mdc")
    _, _, _, filtered = mapping.resolve_agent_filters(
        RunContext(), "", detected, tmp_path, exclusions, named_as_given=()
    )
    placed = [f for d in filtered for f in (*d.instruction_files, *d.rule_files, *d.config_files)]
    assert named in placed


@pytest.mark.unit
@pytest.mark.subsys_map
def test_a_daemon_that_does_not_answer_reads_as_no_ping_and_no_map(monkeypatch, tmp_path):
    """A socket that does not answer is `None` to the callers, who fall back, never an exception."""
    from reporails_cli.core.mapper import daemon, daemon_client

    (tmp_path / "mapper.pid").write_text("100")
    monkeypatch.setattr(daemon, "pid_path", lambda _daemon_dir: tmp_path / "mapper.pid")
    silent = FakeDaemonTransport()
    daemon_dir = RunContext().home().daemon_dir

    assert daemon_client.ping(silent, daemon_dir) is None
    assert (
        daemon_client.map_ruleset_via_daemon(
            silent, daemon_dir, [Path("/p/CLAUDE.md")], Path("/p"), segmentation="legacy"
        )
        is None
    )
    assert daemon.retire_daemon(silent, RunContext().home().daemon_dir, 100) is False
