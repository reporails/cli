"""The credential in effect and where it may be sent: no network code, so any layer may read it.

A credential goes only where its issuer allows. `AILS_API_KEY` is made at reporails.com/account, so its
issuer is reporails.com; a stored sign-in names the website that issued it. A credential goes to its
issuer, to the services that issuer pairs with, and to this machine. Any other destination is refused
with `CredentialNotSentError` and no request is sent.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from urllib.parse import urlsplit

from reporails_cli.core.platform.config.credentials import env_api_key, load_credentials_record
from reporails_cli.core.platform.config.endpoints import DEFAULT_MODEL_URL, DEFAULT_PLATFORM_URL, DEFAULT_SERVER_URL
from reporails_cli.core.platform.contract.errors import CredentialNotSentError, PlatformError
from reporails_cli.core.platform.contract.json_value import JsonObject, as_str
from reporails_cli.core.platform.dto.sign_in import Credential

logger = logging.getLogger(__name__)

# (scheme, host, port) of an address.
_Origin = tuple[str, str, int]

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_DEFAULT_PORTS = {"http": 80, "https": 443}
_ADDRESS_SETTINGS = "AILS_SERVER_URL, AILS_PLATFORM_URL or AILS_MODEL_URL"


def _origin(url: str) -> _Origin | None:
    """The scheme, host and port of an http(s) address; `None` for any other text."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme, host = parts.scheme.lower(), parts.hostname or ""
    if scheme not in _DEFAULT_PORTS or not host:
        return None
    return scheme, host, port or _DEFAULT_PORTS[scheme]


def _text(origin: _Origin) -> str:
    """An origin written as an address, the port left out when it is the scheme's own."""
    scheme, host, port = origin
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}" if port == _DEFAULT_PORTS[scheme] else f"{scheme}://{shown}:{port}"


def _paired(issuer: str) -> tuple[_Origin, ...]:
    """The origins an issuer's credential goes to besides this machine: the issuer's own, and what it pairs with."""
    own = _origin(issuer)
    if own is None:
        return ()
    paired = tuple(o for o in map(_origin, (DEFAULT_SERVER_URL, DEFAULT_MODEL_URL)) if o is not None)
    return (own, *paired) if own == _origin(DEFAULT_PLATFORM_URL) else (own,)


def _default_origins() -> tuple[_Origin, ...]:
    """The origins of the addresses reporails uses when no setting names one."""
    return tuple(o for o in map(_origin, (DEFAULT_PLATFORM_URL, DEFAULT_SERVER_URL, DEFAULT_MODEL_URL)) if o)


def _refusal(destination: str, credential: Credential) -> CredentialNotSentError:
    """The error for a credential that may not go to `destination`, worded with how to fix it."""
    where = destination
    origin = _origin(destination)
    if origin is not None:
        where = _text(origin)
    if credential.source == "environment":
        message = (
            f"AILS_API_KEY is a reporails.com key and is not sent to {where}. "
            f"Unset the address setting that names it ({_ADDRESS_SETTINGS}), or unset AILS_API_KEY."
        )
    elif not credential.issuer:
        message = (
            f"The sign-in on this machine records no website, so it is not sent to {where}. "
            "Run `ails login` to sign in again."
        )
    elif origin is not None and origin in _default_origins():
        message = (
            f"Your sign-in came from {credential.issuer} and is not sent to {where}, the address reporails uses "
            f"by default. Run `ails logout` then `ails login` at {DEFAULT_PLATFORM_URL}, "
            f"or point {_ADDRESS_SETTINGS} at an address that sign-in may reach."
        )
    else:
        message = (
            f"Your sign-in came from {credential.issuer} and is not sent to {where}. "
            f"Unset the address setting that names it ({_ADDRESS_SETTINGS}), "
            f"or run `ails logout` then `ails login` at the website that serves {where}."
        )
    return CredentialNotSentError(message, destination=where, issuer=credential.issuer, source=credential.source)


def api_key_for(destination: str, credential: Credential | None) -> str:
    """The key to send to `destination`: "" for no credential.

    Raises `CredentialNotSentError` when the credential may not go there: a destination that is not its
    issuer, a service the issuer pairs with or a loopback host (`localhost`, `127.0.0.1`, `::1`), or any
    destination for a stored sign-in that records no website.
    """
    if credential is None:
        return ""
    target = _origin(destination)
    reachable = target is not None and (target[1] in _LOOPBACK_HOSTS or target in _paired(credential.issuer))
    if credential.issuer and reachable:
        return credential.key
    raise _refusal(destination, credential)


def stored_credential(record: JsonObject | None = None) -> Credential | None:
    """The stored sign-in (`api_key` and the `site` that issued it), `None` without a key.

    Reads the credentials file unless the caller passes the record it already read.
    Raises `CredentialsUnreadableError` when the file exists but cannot be read or parsed.
    """
    if record is None:
        record = load_credentials_record()
    key = as_str(record.get("api_key"))
    if not key:
        return None
    return Credential(key, as_str(record.get("site")).rstrip("/"), "sign-in")


def degrade_on_fault[T](reader: Callable[[], T], unit: str, fallback: T) -> T:
    """Run a credentials/config read; on PlatformError drop the unit with a visible WARNING.

    The legitimate crash-firewall: a corrupt file surfaces as a WARNING and the
    session continues anonymous, rather than crashing or being debug-buried.
    """
    try:
        return reader()
    except PlatformError as exc:
        logger.warning("Dropping %s and continuing anonymous: %s", unit, exc)
        return fallback


def resolve_credential() -> Credential | None:
    """The credential in effect: `AILS_API_KEY` when set, else the stored sign-in; `None` when neither holds a key.

    Every API key is made at reporails.com/account, so `AILS_API_KEY`'s issuer is reporails.com. An
    unreadable credentials file drops to `None` with a WARNING.
    """
    key = env_api_key()
    if key:
        return Credential(key, DEFAULT_PLATFORM_URL, "environment")
    return degrade_on_fault(stored_credential, "API key", None)


def has_api_key() -> bool:
    """True when an API key is available (env override or stored credentials).

    Client-side affordance gate: distinguishes an authenticated user from an
    anonymous one without consulting the server. This only gates which local
    affordances are offered; the plan itself is whatever the server reports.
    """
    return resolve_credential() is not None
