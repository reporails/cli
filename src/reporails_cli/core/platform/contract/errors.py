"""Typed platform faults raised at adapter boundaries.

Pure layer — imports nothing in-project. Adapters raise a `PlatformError`
subtype when a caught fault cannot be honestly collapsed to a guard-clause
sentinel; callers decide whether to degrade (log + continue) or surface it.
"""

from __future__ import annotations


class PlatformError(Exception):
    """Base for a fault caught at a platform adapter boundary."""


class PlatformUnavailableError(PlatformError):
    """An external platform surface was unreachable or returned an unexpected response."""


class CredentialNotSentError(PlatformError):
    """The credential in effect may not go to `destination`, so no request was sent.

    `issuer` is the website the credential came from ("" when the stored sign-in records none) and
    `source` is where it was read from (`environment` or `sign-in`). The message says how to fix it.
    """

    def __init__(self, message: str, *, destination: str, issuer: str, source: str) -> None:
        super().__init__(message)
        self.destination = destination
        self.issuer = issuer
        self.source = source


class PlatformRefusedError(PlatformUnavailableError):
    """The website answered with a non-2xx status; carries the status and the seconds it asked to wait."""

    def __init__(self, message: str, *, status: int, retry_after: int | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


class CredentialsUnreadableError(PlatformError):
    """The credentials file exists but could not be read or parsed."""


class ConfigUnreadableError(PlatformError):
    """A config file exists but could not be read, is not valid YAML, or is not a mapping.

    Also raised when a config lists a rule package that is not installed.
    """


class InstalledPluginsUnreadableError(PlatformError):
    """Claude Code's `installed_plugins.json` exists but is not valid JSON or not the documented shape."""


class ClaudeSettingsUnreadableError(ConfigUnreadableError):
    """Claude Code's cache of the server-managed settings, `remote-settings.json`, cannot be read, or is not a JSON
    object. A config error, so every interface answers it as it does the other unreadable config files."""


class BundledConfigMissingError(PlatformError):
    """The agent configs that ship with the package are missing or unreadable: a broken install."""


class XrayPageError(PlatformError):
    """The x-ray page did not start, or did not answer within the time given to it."""
