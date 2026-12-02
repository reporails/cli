"""The stored tier follows the tier a diagnostics reply names (for the stored key only)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar
from unittest.mock import patch

import httpx
import pytest
import yaml

from reporails_cli.core.platform.config.credentials import effective_tier
from reporails_cli.core.platform.config.endpoints import DEFAULT_PLATFORM_URL, DEFAULT_SERVER_URL
from reporails_cli.core.platform.config.run_context import RunContext
from tests.conftest import ails_client
from tests.unit.test_api_client import _ANCHORS, _make_map, _payload_with_file

pytestmark = pytest.mark.usefixtures("server_reachable")

_ROOT = Path("/tmp/reporails-test-scan-root")


def _seed(home: Path, tier: str, key: str = "rr_stored") -> Path:
    path = home / ".reporails" / "credentials.yml"
    path.parent.mkdir(parents=True)
    record = {"api_key": key, "account": "octocat", "tier": tier, "site": DEFAULT_PLATFORM_URL}
    path.write_text(yaml.dump(record), encoding="utf-8")
    path.chmod(0o600)
    return path


class _Ok:
    status_code = 200

    def __init__(self, tier: str) -> None:
        self._tier = tier

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return {"tier": self._tier, "report": {}}


class _Refused:
    status_code = 429
    headers: ClassVar[dict[str, str]] = {}

    def __init__(self, tier: str) -> None:
        self.text = json.dumps({"error": "rate_limited", "tier": tier, "reset_in": 60})

    def raise_for_status(self) -> None:
        raise httpx.HTTPStatusError("429", request=None, response=self)  # type: ignore[arg-type]


def _lint(
    monkeypatch: pytest.MonkeyPatch,
    home: Path,
    reply: Any,
    env_key: str | None = None,
    base_url: str = DEFAULT_SERVER_URL,
    dev_mode: bool = False,
) -> Any:
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))  # Path.home() reads USERPROFILE on Windows
    if dev_mode:
        monkeypatch.setenv("AILS_DEV_MODE", "1")
    if env_key:
        monkeypatch.setenv("AILS_API_KEY", env_key)
    monkeypatch.setenv("AILS_SERVER_URL", base_url)
    credential = RunContext().credential()
    with (
        patch("reporails_cli.core.platform.adapters.api_client.project_payload", return_value=_payload_with_file()),
        patch("httpx.post", return_value=reply),
    ):
        return ails_client(base_url, credential=credential).lint(_make_map(), anchors=_ANCHORS)


def _stored(path: Path) -> dict[str, str]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


@pytest.mark.unit
@pytest.mark.subsys_api
def test_pro_to_free_refreshes_stored_tier(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _seed(tmp_path, "pro")
    _lint(monkeypatch, tmp_path, _Ok("free"))
    assert _stored(path)["tier"] == "free"
    assert effective_tier() == "free"


@pytest.mark.unit
@pytest.mark.subsys_api
def test_a_server_the_key_may_not_reach_leaves_file_alone(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = _seed(tmp_path, "free")
    before = path.read_text(encoding="utf-8")
    response = _lint(monkeypatch, tmp_path, _Ok("pro"), base_url="https://staging.example.com")
    assert response.funnel_error is not None and response.funnel_error.error == "credential_not_sent"
    assert path.read_text(encoding="utf-8") == before


@pytest.mark.unit
@pytest.mark.subsys_api
def test_refresh_never_overwrites_a_concurrent_sign_in(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from reporails_cli.core.platform.config import credentials as owner

    path = _seed(tmp_path, "free")
    real = owner.yaml.safe_load
    calls = {"n": 0}

    def _login_lands_between_reads(text: str) -> Any:
        calls["n"] += 1
        if calls["n"] == 2:  # the re-read just before the replace
            return {"api_key": "rr_new", "account": "other", "tier": "free"}
        return real(text)

    monkeypatch.setattr(owner.yaml, "safe_load", _login_lands_between_reads)
    owner.refresh_stored_tier("rr_stored", "pro")
    assert _stored(path)["tier"] == "free"
    assert [p.name for p in path.parent.iterdir()] == ["credentials.yml"]
