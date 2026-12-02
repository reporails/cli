"""Where a credential may go: the one rule `api_key_for`, and the readers that build the credential it judges."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.api_key import api_key_for, resolve_credential, stored_credential
from reporails_cli.core.platform.config.endpoints import DEFAULT_MODEL_URL, DEFAULT_PLATFORM_URL, DEFAULT_SERVER_URL
from reporails_cli.core.platform.contract.errors import CredentialNotSentError, CredentialsUnreadableError
from reporails_cli.core.platform.dto.sign_in import Credential

_DEFAULT_ISSUER = DEFAULT_PLATFORM_URL
_DDEV_ISSUER = "https://reporails.ddev.site"

_ALWAYS_THERE = ("http://localhost:8001", "http://127.0.0.1:8787", "http://[::1]:9")
_NEVER_THERE = (
    "https://evil.example",
    "https://api.reporails.com.evil.example",
    "https://evil.example/reporails.com",
    "ftp://reporails.com",
    "not an address",
)


def _allowed(issuer: str) -> tuple[str, ...]:
    """Every destination the rule lets a credential issued by `issuer` reach."""
    if not issuer:
        return ()
    own = (issuer, f"{issuer}/account")
    if issuer != DEFAULT_PLATFORM_URL:
        return (*own, *_ALWAYS_THERE)
    return (*own, DEFAULT_SERVER_URL, DEFAULT_MODEL_URL, f"{DEFAULT_MODEL_URL}/m1", *_ALWAYS_THERE)


def _refused(issuer: str) -> tuple[str, ...]:
    """Destinations the rule stops a credential issued by `issuer` from reaching."""
    everything = (DEFAULT_PLATFORM_URL, DEFAULT_SERVER_URL, DEFAULT_MODEL_URL, _DDEV_ISSUER, *_NEVER_THERE)
    scheme_differs = (issuer.replace("https://", "http://", 1),) if issuer else ()
    return tuple(d for d in (*everything, *scheme_differs, *_ALWAYS_THERE) if d not in _allowed(issuer))


_CASES = [
    (issuer, destination, True) for issuer in (_DEFAULT_ISSUER, _DDEV_ISSUER) for destination in _allowed(issuer)
] + [(issuer, destination, False) for issuer in (_DEFAULT_ISSUER, _DDEV_ISSUER, "") for destination in _refused(issuer)]


@pytest.mark.unit
@pytest.mark.subsys_api
@pytest.mark.parametrize(("issuer", "destination", "sent"), _CASES)
def test_a_sign_in_goes_only_where_its_issuer_allows(issuer: str, destination: str, sent: bool) -> None:
    credential = Credential("tok_1", issuer, "sign-in")
    if sent:
        assert api_key_for(destination, credential) == "tok_1"
        return
    with pytest.raises(CredentialNotSentError) as raised:
        api_key_for(destination, credential)
    assert raised.value.issuer == issuer
    assert raised.value.source == "sign-in"
    assert raised.value.destination
    assert "tok_1" not in str(raised.value)


@pytest.mark.unit
@pytest.mark.subsys_api
@pytest.mark.parametrize(
    ("destination", "sent"),
    [
        (DEFAULT_SERVER_URL, True),
        (DEFAULT_MODEL_URL, True),
        (DEFAULT_PLATFORM_URL, True),
        ("http://localhost:8001", True),
        ("http://127.0.0.2:9000", False),
        ("https://evil.example", False),
        ("https://reporails.ddev.site", False),
    ],
)
def test_an_api_key_counts_as_a_reporails_com_key(destination: str, sent: bool) -> None:
    credential = Credential("rr_key", DEFAULT_PLATFORM_URL, "environment")
    if sent:
        assert api_key_for(destination, credential) == "rr_key"
        return
    with pytest.raises(CredentialNotSentError) as raised:
        api_key_for(destination, credential)
    assert raised.value.source == "environment"
    assert "AILS_API_KEY" in str(raised.value)


@pytest.mark.unit
@pytest.mark.subsys_api
def test_the_message_says_how_to_fix_each_case() -> None:
    known = Credential("tok", _DDEV_ISSUER, "sign-in")
    with pytest.raises(CredentialNotSentError) as raised:
        api_key_for("https://api.reporails.com", known)
    message = str(raised.value)
    assert _DDEV_ISSUER in message
    assert "https://api.reporails.com" in message
    assert "AILS_SERVER_URL" in message and "`ails logout` then `ails login`" in message
    with pytest.raises(CredentialNotSentError) as raised:
        api_key_for("https://api.reporails.com", Credential("tok", "", "sign-in"))
    assert "records no website" in str(raised.value) and "`ails login`" in str(raised.value)


@pytest.mark.unit
@pytest.mark.subsys_api
def test_no_credential_sends_no_key_to_any_destination() -> None:
    assert api_key_for("https://evil.example", None) == ""


def _store(home: Path, text: str) -> None:
    path = home / ".reporails" / "credentials.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.fixture
def home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("AILS_API_KEY", raising=False)
    return tmp_path


@pytest.mark.unit
@pytest.mark.subsys_api
def test_the_stored_sign_in_carries_the_website_it_records(home: Path) -> None:
    _store(home, "api_key: tok_1\nsite: https://reporails.ddev.site/\n")
    assert stored_credential() == Credential("tok_1", "https://reporails.ddev.site", "sign-in")


@pytest.mark.unit
@pytest.mark.subsys_api
def test_a_stored_sign_in_without_a_site_has_no_issuer(home: Path) -> None:
    _store(home, "api_key: tok_1\naccount: octo\n")
    assert stored_credential() == Credential("tok_1", "", "sign-in")


@pytest.mark.unit
@pytest.mark.subsys_api
@pytest.mark.parametrize("content", [None, "account: octo\n", "api_key: ''\n"])
def test_no_key_is_no_credential(home: Path, content: str | None) -> None:
    if content is not None:
        _store(home, content)
    assert stored_credential() is None
    assert resolve_credential() is None


@pytest.mark.unit
@pytest.mark.subsys_api
def test_the_environment_key_wins_over_the_stored_sign_in(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _store(home, "api_key: tok_1\nsite: https://reporails.ddev.site\n")
    monkeypatch.setenv("AILS_API_KEY", "rr_env")
    assert resolve_credential() == Credential("rr_env", DEFAULT_PLATFORM_URL, "environment")


@pytest.mark.unit
@pytest.mark.subsys_api
def test_an_unreadable_file_is_a_fault_to_the_strict_reader_and_no_credential_to_the_run(
    home: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _store(home, "api_key: [unterminated")
    with pytest.raises(CredentialsUnreadableError):
        stored_credential()
    assert resolve_credential() is None
    assert "continuing anonymous" in caplog.text


@pytest.mark.unit
@pytest.mark.subsys_api
def test_a_refusal_at_a_default_address_does_not_tell_the_user_to_unset_a_setting() -> None:
    with pytest.raises(CredentialNotSentError) as raised:
        api_key_for(DEFAULT_MODEL_URL, Credential("tok_1", _DDEV_ISSUER, "sign-in"))
    message = str(raised.value)
    assert "Unset" not in message
    assert "ails login" in message and DEFAULT_PLATFORM_URL in message


@pytest.mark.unit
@pytest.mark.subsys_api
def test_a_refusal_at_a_named_address_still_names_the_setting_to_unset() -> None:
    with pytest.raises(CredentialNotSentError) as raised:
        api_key_for("https://evil.example", Credential("tok_1", _DEFAULT_ISSUER, "sign-in"))
    assert "Unset the address setting" in str(raised.value)
