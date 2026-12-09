"""Behavioral tests for the check-command support helpers.

`_resume_check_timeout` must never touch `signal.setitimer` on win32 — that
module attribute does not exist there (no SIGALRM/setitimer support), which is
exactly what `mypy --platform=win32` catches statically. This guard mirrors
the one already on `_pause_check_timeout`.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.cli import check_support

# ── AILS_MODEL_OFFLINE + a partial/absent model set is not silent ──


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.module("src/reporails_cli/interfaces/cli/check_support.py")
def test_ensure_model_or_exit_announces_content_checks_skipped(monkeypatch, capsys):
    """REGRESSION: `AILS_MODEL_OFFLINE` with no (or only a partial) model set on
    disk must say content checks were skipped, not score on with no notice."""
    monkeypatch.setattr(check_support, "ensure_models_available", lambda _fetch, _run: None)

    assert check_support._ensure_model_or_exit(RunContext()) is False

    err = capsys.readouterr().err
    assert "content checks were skipped" in err
    assert "AILS_MODEL_OFFLINE" in err
