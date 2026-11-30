"""Which API key and server a request uses: no network code, so any layer may read it."""

from __future__ import annotations

import logging
from collections.abc import Callable
from urllib.parse import urlsplit

from reporails_cli.core.platform.config.credentials import env_api_key, load_credentials_record
from reporails_cli.core.platform.config.endpoints import DEFAULT_PLATFORM_URL, DEFAULT_SERVER_URL, server_url
from reporails_cli.core.platform.contract.errors import PlatformError
from reporails_cli.core.platform.contract.json_value import JsonObject, as_str

logger = logging.getLogger(__name__)


def api_key_from_credentials() -> str:
    """Read API key from ~/.reporails/credentials.yml (set by `ails login`).

    Returns "" only for genuine absence (no file / no key). Raises
    CredentialsUnreadableError when the file exists but cannot be read or parsed.
    """
    return str(load_credentials_record().get("api_key") or "")


def degrade_on_fault(reader: Callable[[], str], unit: str) -> str:
    """Run a credentials/config read; on PlatformError drop the unit with a visible WARNING.

    The legitimate crash-firewall: a corrupt file surfaces as a WARNING and the
    session continues anonymous, rather than crashing or being debug-buried.
    """
    try:
        return reader()
    except PlatformError as exc:
        logger.warning("Dropping %s and continuing anonymous: %s", unit, exc)
        return ""


def resolve_api_key() -> str:
    """The API key in effect: ``AILS_API_KEY`` when set, else the stored credentials.

    Returns "" when neither holds a key; an unreadable credentials file drops
    to "" with a WARNING.
    """
    return env_api_key() or degrade_on_fault(api_key_from_credentials, "API key")


_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def default_server_api_key(key: str) -> str:
    """`key` when ``AILS_SERVER_URL`` is unset or the default server, else "".

    A key paired with another server (a local or staging one) is not returned, so a stored key
    never reaches a host the user points the cli at — including the default model host when the
    diagnostics server is not the default one.
    """
    if server_url() != DEFAULT_SERVER_URL:
        return ""
    return key


def key_for_host(key: str, url: str, default_url: str) -> str:
    """`key` when `url` is `default_url` or a loopback host, else "".

    Loopback (``localhost`` / ``127.0.0.1`` / ``::1``) is the user's own machine, so a stored key may
    go to a local dev server; any other host would be handed a credential the user does not control.
    """
    if url != default_url and urlsplit(url).hostname not in _LOOPBACK_HOSTS:
        return ""
    return key


def diagnostics_server_api_key(key: str) -> str:
    """`key` for the diagnostics client: sent to the default server or a loopback dev stack, else ""."""
    return key_for_host(key, server_url(), DEFAULT_SERVER_URL)


def issuing_site(record: JsonObject) -> str:
    """The website a stored sign-in came from: its `site` field, reporails.com for a record without one."""
    return as_str(record.get("site")) or DEFAULT_PLATFORM_URL


def has_api_key() -> bool:
    """True when an API key is available (env override or stored credentials).

    Client-side affordance gate: distinguishes an authenticated user from an
    anonymous one without consulting the server. This only gates which local
    affordances are offered; the plan itself is whatever the server reports.
    """
    return bool(resolve_api_key())
