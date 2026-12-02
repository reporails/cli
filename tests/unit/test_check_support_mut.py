"""Mutation-killing behavioral tests for `check_support` helpers.

Targets survivors in `serialize_match`, `_resolve_rule_token`,
`apply_generic_scan`, and `_arm_check_timeout`.
"""

from __future__ import annotations

import signal
import sys
from types import SimpleNamespace

import pytest

from reporails_cli.core.lint.rule_pages import serialize_match
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import FileMatch
from reporails_cli.interfaces.cli.check_support import _arm_check_timeout
from reporails_cli.interfaces.cli.explain_support import _resolve_rule_token


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def testserialize_match_none_returns_empty() -> None:
    # Kills L44 `is -> is not`: a None match must short-circuit to {}.
    assert serialize_match(None) == {}


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def testserialize_match_populated_carries_properties() -> None:
    # Kills L44 `is -> is not`: a populated match must NOT return {} early.
    match = FileMatch(type="context", format="md", scope="repo")
    result = serialize_match(match)
    assert result["type"] == "context"
    assert result["format"] == "md"
    assert result["scope"] == "repo"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_resolve_rule_token_maps_slug_to_id(monkeypatch: pytest.MonkeyPatch) -> None:
    # Kills L142 `== -> !=`: a matching slug must resolve to that rule's id.
    fake_rule = SimpleNamespace(slug="my-slug", id="CORE:0001")
    monkeypatch.setattr(
        "reporails_cli.interfaces.cli.explain_support.load_all_rules",
        lambda _run: [fake_rule],
    )
    assert _resolve_rule_token(RunContext(), "my-slug") == "CORE:0001"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_resolve_rule_token_unknown_slug_returns_token(monkeypatch: pytest.MonkeyPatch) -> None:
    # Companion: a non-matching slug falls through to the raw token.
    fake_rule = SimpleNamespace(slug="my-slug", id="CORE:0001")
    monkeypatch.setattr(
        "reporails_cli.interfaces.cli.explain_support.load_all_rules",
        lambda _run: [fake_rule],
    )
    assert _resolve_rule_token(RunContext(), "other-slug") == "other-slug"


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.skipif(sys.platform == "win32", reason="SIGALRM backstop is POSIX-only")
def test_arm_check_timeout_installs_handler(monkeypatch: pytest.MonkeyPatch) -> None:
    # Kills L164 `== -> !=`: on POSIX the SIGALRM handler must actually be installed.
    monkeypatch.setenv("AILS_CHECK_TIMEOUT_S", "600")
    original = signal.getsignal(signal.SIGALRM)
    try:
        _arm_check_timeout()
        installed = signal.getsignal(signal.SIGALRM)
        assert installed is not original
        assert callable(installed)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, original)


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.skipif(sys.platform == "win32", reason="SIGALRM backstop is POSIX-only")
def test_arm_check_timeout_noop_when_ceiling_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    # Kills L167 `<= -> <`: a ceiling of 0 must disable the backstop (no handler installed).
    monkeypatch.setenv("AILS_CHECK_TIMEOUT_S", "0")
    original = signal.getsignal(signal.SIGALRM)
    try:
        _arm_check_timeout()
        assert signal.getsignal(signal.SIGALRM) is original
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, original)
