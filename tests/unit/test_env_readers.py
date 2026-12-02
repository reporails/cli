"""The config layer's environment readers: what each returns for unset, blank and padded values."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from reporails_cli.core.platform.config.endpoints import (
    DEFAULT_PLATFORM_URL,
    DEFAULT_SERVER_URL,
    platform_url,
    server_url,
)

_VAR = "AILS_TEST_ENV_READER"


@pytest.mark.unit
@pytest.mark.subsys_api
@pytest.mark.parametrize(
    ("var", "reader", "default"),
    [
        ("AILS_SERVER_URL", server_url, DEFAULT_SERVER_URL),
        ("AILS_PLATFORM_URL", platform_url, DEFAULT_PLATFORM_URL),
    ],
)
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        ("/", None),
        ("http://localhost:8001/", "http://localhost:8001"),
        ("  http://localhost:8001  ", "http://localhost:8001"),
        ("http://localhost:8001", "http://localhost:8001"),
    ],
)
def test_address_readers_are_stripped_without_trailing_slash_else_default(
    monkeypatch: pytest.MonkeyPatch,
    var: str,
    reader: Callable[[], str],
    default: str,
    value: str | None,
    expected: str | None,
) -> None:
    if value is None:
        monkeypatch.delenv(var, raising=False)
    else:
        monkeypatch.setenv(var, value)
    assert reader() == (expected or default)
