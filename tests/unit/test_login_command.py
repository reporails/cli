"""`ails login` and `ails logout`: the real app, with the website, the server and the browser stubbed."""

from __future__ import annotations

import sys
from pathlib import Path

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from reporails_cli.core.platform.adapters import programs
from reporails_cli.core.platform.adapters.key_check import check_api_key
from reporails_cli.core.platform.adapters.sign_in import revoke_sign_in
from reporails_cli.core.platform.config.credentials import credentials_path, read_credentials
from reporails_cli.core.platform.dto.diagnostics import Notice
from reporails_cli.core.platform.dto.sign_in import Credential, KeyCheck, PollOutcome, SignedIn, SignInGrant
from reporails_cli.interfaces.cli import login_flow
from reporails_cli.interfaces.cli.main import app

runner = CliRunner(env={"COLUMNS": "200"})  # no line wrapping inside the asserted sentences
_GRANT = SignInGrant("dev-1", "ABCD-EFGH", "https://reporails.com/oauth/device?user_code=ABCD-EFGH", 600, 5)


def _signed_in(tier: str = "free", notices: tuple[Notice, ...] = ()) -> PollOutcome:
    return PollOutcome("signed_in", SignedIn("tok-new", "octo", tier, "laptop", notices))


class _Site:
    """The website, the diagnostics server and the clock as the command sees them."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []
        self.polls: list[PollOutcome] = []
        self.poll_calls = 0
        self.start_error: Exception | None = None
        self.check = KeyCheck("unavailable", reason="offline")
        self.checked_keys: list[str] = []
        self.revoked: list[str] = []
        self.revoke_error: Exception | None = None
        self.opened: list[str] = []
        self.grant = _GRANT
        monkeypatch.setattr(login_flow.time, "sleep", self._sleep)
        monkeypatch.setattr(login_flow.time, "monotonic", lambda: self.now)
        monkeypatch.setattr(login_flow, "start_sign_in", self._start)
        monkeypatch.setattr(login_flow, "poll_sign_in", self._poll)
        monkeypatch.setattr(login_flow, "revoke_sign_in", self._revoke)
        monkeypatch.setattr(login_flow, "check_api_key", self._check)
        monkeypatch.setattr(programs, "launch_detached", lambda cmd, *, cwd: self.opened.append(cmd[-1]))

    def _sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds

    def _start(self, site: str, machine: str) -> SignInGrant:
        if self.start_error:
            raise self.start_error
        return self.grant

    def _poll(self, site: str, device_code: str) -> PollOutcome:
        self.poll_calls += 1
        return self.polls.pop(0) if self.polls else PollOutcome("pending")

    def _revoke(self, site: str, credential: Credential) -> None:
        self.revoked.append(credential.key)
        if self.revoke_error:
            raise self.revoke_error

    def _check(self, credential: Credential, tier: str) -> KeyCheck:
        self.checked_keys.append(credential.key)
        return self.check


# The autouse fixture in conftest already clears the CI variables.
_ENV_THAT_DECIDES = ("DISPLAY", "WAYLAND_DISPLAY", "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "BROWSER")


class _FakeSys:
    """`sys` for the command with one thing changed: the platform."""

    def __init__(self, platform: str) -> None:
        self.platform = platform

    def __getattr__(self, name: str) -> object:
        return getattr(sys, name)


def _on_platform(monkeypatch: pytest.MonkeyPatch, platform: str = "darwin") -> None:
    """Run the command on `platform`, with no screen and no SSH session unless the test sets one."""
    for name in _ENV_THAT_DECIDES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(programs, "sys", _FakeSys(platform))


@pytest.fixture
def site(monkeypatch: pytest.MonkeyPatch) -> _Site:
    monkeypatch.setenv("AILS_PLATFORM_URL", "https://reporails.com")  # the stub answers; nothing is contacted
    return _Site(monkeypatch)


def _store(record: dict[str, str]) -> Path:
    path = credentials_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.dump(record), encoding="utf-8")
    return path


_LOGIN_RECORD = {
    "api_key": "tok-old",
    "account": "octo",
    "tier": "free",
    "signed_in_at": "2026-10-01T00:00:00+00:00",
    "site": "https://reporails.com",
}


# --- login: a fresh sign-in -------------------------------------------------


# --- login: what the report says --------------------------------------------


# --- login: already signed in -----------------------------------------------


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_login_does_not_send_the_stored_sign_in_to_another_server(site: _Site, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(login_flow, "check_api_key", check_api_key)
    posts: list[str] = []
    monkeypatch.setattr(httpx, "post", lambda url, **kw: posts.append(url) or httpx.Response(204))
    monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.2:9000")
    _store(_LOGIN_RECORD)
    result = runner.invoke(app, ["login"])
    assert result.exit_code == 0
    assert "Signed in as @octo (Free)" in result.output
    assert "not confirmed" in result.output
    assert "http://127.0.0.2:9000" in result.output
    assert "`ails logout` then `ails login`" in result.output
    assert posts == []
    assert site.poll_calls == 0
    assert read_credentials()["api_key"] == "tok-old"


# --- logout -----------------------------------------------------------------


def _real_logout(site: _Site, monkeypatch: pytest.MonkeyPatch, platform: str) -> list[str]:
    """Logout with the real revoke, against `platform`; returns the URLs posted to."""
    monkeypatch.setattr(login_flow, "revoke_sign_in", revoke_sign_in)
    monkeypatch.setenv("AILS_PLATFORM_URL", platform)
    posts: list[str] = []
    monkeypatch.setattr(httpx, "post", lambda url, **kw: posts.append(url) or httpx.Response(204))
    return posts


def _login_with_promo(site: _Site, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    promo = Notice("ad", "info", "Fixture promo", "", kind="promo")
    warn = Notice("pay", "warn", "Payment failed", "")
    site.polls = [_signed_in("free", (promo, warn))]
    return runner.invoke(app, ["login"]).output
