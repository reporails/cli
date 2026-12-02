"""The website sign-in adapter: request shapes, reply classification, transport faults."""

from __future__ import annotations

from urllib.parse import parse_qs

import httpx
import pytest

from reporails_cli.core.platform.adapters.sign_in import poll_sign_in, start_sign_in
from reporails_cli.core.platform.config.endpoints import DEFAULT_PLATFORM_URL, platform_url
from reporails_cli.core.platform.contract.errors import (
    PlatformRefusedError,
    PlatformUnavailableError,
)

_SITE = "http://site"
_GRANT = {
    "device_code": "dev-1",
    "user_code": "ABCD-EFGH",
    "verification_uri_complete": "http://site/oauth/device?user_code=ABCD-EFGH",
    "expires_in": 600,
    "interval": 5,
}


def _serve(monkeypatch: pytest.MonkeyPatch, handler) -> list[httpx.Request]:
    """Route `httpx.post` through a mock transport; returns the requests the adapter made."""
    seen: list[httpx.Request] = []

    def _record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        result = handler(request)
        if isinstance(result, Exception):
            raise result
        return result

    client = httpx.Client(transport=httpx.MockTransport(_record))
    monkeypatch.setattr(httpx, "post", lambda url, **kw: client.post(url, **kw))
    return seen


def _form(request: httpx.Request) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(request.content.decode()).items()}


@pytest.mark.unit
@pytest.mark.subsys_api
@pytest.mark.parametrize(
    ("raw", "accepted"),
    [
        (600, True),
        ("600", True),
        (600.0, True),
        (True, False),
        ("10m", False),
        (600.5, False),
        (None, False),
    ],
)
def test_start_reads_expires_in_as_a_whole_number(monkeypatch: pytest.MonkeyPatch, raw: object, accepted: bool) -> None:
    _serve(monkeypatch, lambda r: httpx.Response(200, json={**_GRANT, "expires_in": raw}))
    if accepted:
        assert start_sign_in(_SITE, "laptop").expires_in == 600
    else:
        with pytest.raises(PlatformUnavailableError):
            start_sign_in(_SITE, "laptop")


@pytest.mark.unit
@pytest.mark.subsys_api
def test_poll_success_reads_the_credential_account_and_notices(monkeypatch: pytest.MonkeyPatch) -> None:
    body = {
        "access_token": "tok-1",
        "expires_in": 31536000,
        "account": {"login": "octo", "tier": "pro"},
        "machine": "laptop",
        "notices": [{"id": "n1", "level": "info", "text": "Hello", "url": ""}, {"bad": True}],
    }
    _serve(monkeypatch, lambda r: httpx.Response(200, json=body))
    outcome = poll_sign_in(_SITE, "dev-1")
    assert outcome.status == "signed_in"
    assert outcome.signed_in is not None
    got = outcome.signed_in
    assert (got.access_token, got.login, got.tier, got.machine) == ("tok-1", "octo", "pro", "laptop")
    assert [n.id for n in got.notices] == ["n1"]


@pytest.mark.unit
@pytest.mark.subsys_api
def test_platform_url_uses_env_or_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AILS_PLATFORM_URL", " http://127.0.0.1:9000/ ")
    assert platform_url() == "http://127.0.0.1:9000"
    monkeypatch.delenv("AILS_PLATFORM_URL")
    assert platform_url() == DEFAULT_PLATFORM_URL == "https://reporails.com"


@pytest.mark.unit
@pytest.mark.subsys_api
@pytest.mark.parametrize(
    ("headers", "retry_after"), [({"Retry-After": "600"}, 600), ({}, None), ({"Retry-After": "soon"}, None)]
)
def test_a_refused_start_carries_the_status_and_the_wait(
    monkeypatch: pytest.MonkeyPatch, headers: dict[str, str], retry_after: int | None
) -> None:
    _serve(monkeypatch, lambda r: httpx.Response(429, json={"error": "rate_limited"}, headers=headers))
    with pytest.raises(PlatformRefusedError) as caught:
        start_sign_in(_SITE, "laptop")
    assert (caught.value.status, caught.value.retry_after) == (429, retry_after)
