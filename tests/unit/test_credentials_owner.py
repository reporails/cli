"""The credentials owner: reading, the tier in effect, clearing and the recent sign-in check."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from reporails_cli.core.platform.config import credentials

NOW = datetime(2026, 5, 10, 12, 0, tzinfo=UTC)


class _Clock(datetime):
    """The `datetime` the credentials owner reads, fixed to `NOW`."""

    @classmethod
    def now(cls, tz=None):  # type: ignore[no-untyped-def,override]
        return NOW


@pytest.fixture(autouse=True)
def _fixed_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(credentials, "datetime", _Clock)


def _signed_in_recently(key: str) -> bool:
    return credentials.signed_in_recently(key)


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    return tmp_path


def _store(home: Path, text: str) -> None:
    path = home / ".reporails" / "credentials.yml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(text, encoding="utf-8")


# --- write_credentials_file: permissions and atomic replace (moved from the retired auth command tests) ---


def _record() -> dict[str, str]:
    return {"api_key": "KEY", "account": "octocat", "tier": "free"}
