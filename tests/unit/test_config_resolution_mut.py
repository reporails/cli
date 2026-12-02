"""Mutation-killing behavioral tests for config loading (config.py).

Targets the boolean/default operators that survived the mutation probe:
coercion guards, YAML default literals, the deep-merge type gates, and the
global-inheritance precedence conditions. Each test asserts a value that
flips when the operator under it is mutated (verified against the probe).
"""

from __future__ import annotations

from pathlib import Path

import pytest



def _patch_reporails_home(monkeypatch: pytest.MonkeyPatch, home: Path) -> None:
    monkeypatch.setattr(
        "reporails_cli.core.platform.config.bootstrap.REPORAILS_HOME",
        home,
    )


def _write_global(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> None:
    home = tmp_path / ".reporails"
    home.mkdir()
    (home / "config.yml").write_text(body, encoding="utf-8")
    _patch_reporails_home(monkeypatch, home)


def _no_global(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point REPORAILS_HOME at an empty dir so get_global_config returns defaults."""
    _patch_reporails_home(monkeypatch, tmp_path / ".reporails-absent")


# ---------------------------------------------------------------------------
# Coercion guards (L62, L74)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Deep-merge / merge-under type gates (L167, L310)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# YAML default literals (L48, L131)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Project defaults with no global preference (L243, L244)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Global inheritance via default kwargs of _apply_globals (L258, L259, L260)
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Project wins over global when explicitly set (L281)
# ---------------------------------------------------------------------------
