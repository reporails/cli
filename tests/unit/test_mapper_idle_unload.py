"""Idle model-release behavior for the mapper daemon and MCP server (fix A)."""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.mcp import idle_release
from tests.fake_models import fresh_models


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_unload_resets_loaded_model() -> None:
    # unload() must drop the resident ONNX embedder so its memory is reclaimed;
    # the next `.st` access reloads. Idempotent — safe to call when nothing is loaded.
    models = fresh_models()
    models._st = object()  # stand in for a loaded embedder
    models.unload()
    assert models._st is None
    models.unload()  # no-op when already unloaded
    assert models._st is None


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_daemon_idle_timeout_defaults_on(monkeypatch) -> None:
    # The suite env seeds a short idle bound; this test reads the product default, so it unsets it.
    monkeypatch.delenv("AILS_DAEMON_IDLE_S", raising=False)
    assert RunContext().environment().daemon_idle_s == 1800


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_daemon_idle_timeout_env_override(monkeypatch) -> None:
    monkeypatch.setenv("AILS_DAEMON_IDLE_S", "5")
    assert RunContext().environment().daemon_idle_s == 5


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_daemon_idle_timeout_zero_disables(monkeypatch) -> None:
    monkeypatch.setenv("AILS_DAEMON_IDLE_S", "0")
    assert RunContext().environment().daemon_idle_s is None


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_mcp_idle_timeout_defaults_on(monkeypatch) -> None:
    assert idle_release._parse_idle_timeout() == idle_release._DEFAULT_IDLE_S


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_mcp_idle_timeout_zero_disables(monkeypatch) -> None:
    monkeypatch.setenv("AILS_MCP_IDLE_S", "0")
    assert idle_release._parse_idle_timeout() is None


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_mcp_idle_timeout_env_override(monkeypatch) -> None:
    monkeypatch.setenv("AILS_MCP_IDLE_S", "5")
    assert idle_release._parse_idle_timeout() == 5


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_idle_env_blank_falls_back_to_default(monkeypatch) -> None:
    monkeypatch.setenv("AILS_DAEMON_IDLE_S", "")
    assert RunContext().environment().daemon_idle_s == 1800


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_idle_env_non_numeric_falls_back_to_default(monkeypatch) -> None:
    monkeypatch.setenv("AILS_DAEMON_IDLE_S", "30m")
    assert RunContext().environment().daemon_idle_s == 1800


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_idle_watchdog_disabled_returns_immediately(monkeypatch) -> None:
    import asyncio

    monkeypatch.setenv("AILS_MCP_IDLE_S", "0")
    asyncio.run(asyncio.wait_for(idle_release._idle_watchdog(fresh_models()), timeout=1))


@pytest.mark.unit
@pytest.mark.subsys_runtime
def test_idle_watchdog_unloads_once_while_idle(monkeypatch) -> None:
    import asyncio

    monkeypatch.setenv("AILS_MCP_IDLE_S", "1")
    monkeypatch.setattr(idle_release._activity, "last", 0.0)
    monkeypatch.setattr(idle_release.time, "monotonic", lambda: 10_000.0)  # always idle

    calls = {"unload": 0}

    class _FakeModels:
        def unload(self) -> None:
            calls["unload"] += 1

    polls = {"n": 0}

    async def _fake_sleep(_seconds: float) -> None:
        polls["n"] += 1
        if polls["n"] >= 3:
            raise asyncio.CancelledError

    monkeypatch.setattr(idle_release.asyncio, "sleep", _fake_sleep)

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(idle_release._idle_watchdog(_FakeModels()))

    assert calls["unload"] == 1  # unloaded once, not once per poll
