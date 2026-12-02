"""Which notices are due: a warning or an announcement always, an info once per local day."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest

from reporails_cli.core.platform.adapters import notices_seen
from reporails_cli.core.platform.dto.diagnostics import Notice

WARN = Notice("w", "warn", "Payment failed")
INFO = Notice("i", "info", "Pro ends soon")
NOON = datetime(2026, 5, 10, 12, 0)


class _Clock(datetime):
    """The `datetime` the adapter reads, fixed to `moment` by `_due`."""

    moment = NOON

    @classmethod
    def now(cls, tz=None):  # type: ignore[no-untyped-def,override]
        return cls.moment


def _due(notices: tuple[Notice, ...], moment: datetime) -> tuple[Notice, ...]:
    """What `due_notices` returns when the local time is `moment`."""
    _Clock.moment = moment
    return notices_seen.due_notices(notices)


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(notices_seen, "datetime", _Clock)


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    return tmp_path


def _state(home: Path) -> dict[str, str]:
    return json.loads((home / ".reporails" / "notices-seen.json").read_text(encoding="utf-8"))


PROMO = Notice("p", "info", "Fixture promo", kind="promo")
WARN_PROMO = Notice("wp", "warn", "Loud announcement", kind="promo")
