"""`--heal`'s write gate: a present key is not enough on its own.

`has_api_key()` only checks that a key STRING is set (env override or stored
credentials) — it never asks the server whether that key is any good. A run
that sends the key in the same invocation and gets it rejected must not then
treat the key as authenticating the write pass just because the string is
non-empty.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.config.run_context import RunContext

pytestmark = pytest.mark.module("src/reporails_cli/interfaces/cli/check_support.py")


class TestHealAuthGate:
    @pytest.mark.subsys_cli_ux
    @pytest.mark.unit
    @pytest.mark.subsys_heal
    def test_no_key_is_not_authed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from reporails_cli.interfaces.cli.check_support import _heal_authed

        assert _heal_authed(RunContext(), None) is False
