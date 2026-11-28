"""`--offline` holds for its own run only: later runs and a daemon forked by it stay online."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.core.mapper import daemon
from reporails_cli.core.platform.config.bootstrap import offline_requested, run_offline
from reporails_cli.core.platform.config.run_context import RunContext


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_offline_flag_does_not_outlive_the_check_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from reporails_cli.interfaces.cli import check_flow
    from reporails_cli.interfaces.cli.main import app

    monkeypatch.delenv("AILS_OFFLINE", raising=False)
    during: list[bool] = []
    monkeypatch.setattr(check_flow, "run_check_flow", lambda _state: during.append(offline_requested()))
    CliRunner().invoke(app, ["check", str(tmp_path), "--offline"])
    assert during == [True]
    assert "AILS_OFFLINE" not in os.environ


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_a_preset_offline_value_is_put_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AILS_OFFLINE", "yes")
    with run_offline(True):
        assert os.environ["AILS_OFFLINE"] == "1"
    assert os.environ["AILS_OFFLINE"] == "yes"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.skipif(not hasattr(os, "fork"), reason="the mapper daemon runs only where processes fork")
def test_a_daemon_forked_during_an_offline_run_serves_with_the_run_it_prepared(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AILS_OFFLINE", raising=False)
    seen: list[str] = []
    served_with: list[RunContext] = []
    parent_run, child_run = RunContext(), RunContext()

    def new_daemon_run() -> RunContext:
        seen.append("prepared")
        return child_run

    def become_daemon(_transport: object, _fetch: object, run: RunContext, new_run: object) -> None:
        seen.append("serving")
        served_with.append(run)
        assert new_run is new_daemon_run

    monkeypatch.setattr(daemon, "is_daemon_running", lambda _run: False)
    monkeypatch.setattr(daemon.os, "fork", lambda: 0)
    monkeypatch.setattr(daemon, "_become_daemon", become_daemon)
    monkeypatch.setattr(daemon, "socket_path", lambda _run: Path(os.devnull + ".none"))
    with run_offline(True):
        daemon._fork_daemon(None, None, parent_run.home().daemon_dir, new_daemon_run)  # type: ignore[arg-type]
    assert seen == ["prepared", "serving"]
    assert served_with == [child_run]
    assert served_with[0] is not parent_run
