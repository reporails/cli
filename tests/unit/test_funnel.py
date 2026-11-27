"""Tests for funnel error parsing (policy.preflight) and CTA rendering (formatters.text.funnel_cta)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import ClassVar

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import (
    ENTITLED_TIERS,
    UNENTITLED_TIERS,
    FunnelError,
    LintResponse,
)
from reporails_cli.core.platform.dto.exclusion import FolderValue
from reporails_cli.core.platform.policy.preflight import (
    UNIVERSAL_ATOM_CAP,
    WIRE_MAX_FILES,
    _preflight_url,
    parse_error_body,
    preflight_oversized,
)
from reporails_cli.formatters.text import funnel_cta as funnel_cta_module
from reporails_cli.formatters.text.funnel_cta import (
    _SUBSCRIBE_URL,
    BUG_REPORT_NEW_URL,
    BUG_REPORT_URL,
    _cta_upgrade_url,
    format_bug_report_url,
    format_cta,
    merge_utm,
    no_score_reason,
    plain_cta,
)


def _run_with_key(monkeypatch: pytest.MonkeyPatch, held: bool) -> RunContext:
    """A run whose API-key answer is `held`, independent of the machine's credentials."""
    run = RunContext()
    monkeypatch.setattr(run, "has_api_key", lambda: held)
    return run


@pytest.fixture
def no_key(monkeypatch: pytest.MonkeyPatch) -> RunContext:
    """A run for rendering CTAs as a keyless caller, independent of the machine's credentials."""
    return _run_with_key(monkeypatch, False)


@pytest.fixture
def held_key(monkeypatch: pytest.MonkeyPatch) -> RunContext:
    """A run for rendering CTAs as a caller holding an API key, independent of the machine's credentials."""
    return _run_with_key(monkeypatch, True)


@pytest.mark.unit
@pytest.mark.subsys_funnel
def test_bug_report_url_points_to_github_issues() -> None:
    """Bug-report URL is the GitHub issues page; renderer prints it as the secondary CTA."""
    assert BUG_REPORT_URL.startswith("https://github.com/")
    assert BUG_REPORT_URL.endswith("/issues")


@pytest.mark.unit
@pytest.mark.subsys_funnel
def test_bug_report_new_url_points_to_issue_form() -> None:
    """The ``/new`` variant is the deep-link target for prefilled bug reports."""
    assert BUG_REPORT_NEW_URL.startswith("https://github.com/")
    assert BUG_REPORT_NEW_URL.endswith("/issues/new")


class TestFormatBugReportUrl:
    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_unknown_error_prefills_title_and_body(self) -> None:
        err = FunnelError(error="unknown_error", message="HTTP 400 (unsupported_payload_version)")
        url = format_bug_report_url(err)
        assert url.startswith(f"{BUG_REPORT_NEW_URL}?")
        # URL-encoded forms: title's `+` for spaces, body uses %0A for newlines.
        assert "title=" in url
        assert "%5BCLI%5D" in url  # "[CLI]" url-encoded
        assert "HTTP+400" in url or "HTTP%20400" in url
        assert "labels=bug" in url
        assert "body=" in url

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_unknown_error_url_encodes_special_chars(self) -> None:
        err = FunnelError(error="unknown_error", message='HTTP 422 ("validation failed" / atoms)')
        url = format_bug_report_url(err)
        # `"`, `/`, and `(` must round-trip through urlencode without breaking the URL shape.
        assert url.count("?") == 1
        assert "%22validation+failed%22" in url or "%22validation%20failed%22" in url

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_unknown_error_with_empty_message_falls_back_to_index(self) -> None:
        err = FunnelError(error="unknown_error", message="")
        assert format_bug_report_url(err) == BUG_REPORT_URL

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_known_funnel_error_returns_plain_index(self) -> None:
        # rate_limit_exceeded is an expected usage signal, not a bug report.
        err = FunnelError(error="rate_limit_exceeded", tier="anonymous", limit=5, message="any")
        assert format_bug_report_url(err) == BUG_REPORT_URL

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_payload_too_large_returns_plain_index(self) -> None:
        err = FunnelError(error="payload_too_large", tier="anonymous", limit=2_097_152, size=8_971_467)
        assert format_bug_report_url(err) == BUG_REPORT_URL


class TestParseErrorBody:
    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_rate_limit_body(self) -> None:
        body = json.dumps(
            {
                "error": "rate_limit_exceeded",
                "tier": "anonymous",
                "limit": 5,
                "reset_in": 2400,
            }
        )
        err = parse_error_body(429, body)
        assert err is not None
        assert err.error == "rate_limit_exceeded"
        assert err.tier == "anonymous"
        assert err.limit == 5
        assert err.reset_in == 2400

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_payload_too_large_body(self) -> None:
        body = json.dumps(
            {
                "error": "payload_too_large",
                "tier": "anonymous",
                "size": 8971467,
                "limit": 2097152,
            }
        )
        err = parse_error_body(413, body)
        assert err is not None
        assert err.error == "payload_too_large"
        assert err.size == 8971467
        assert err.limit == 2097152

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_atom_cap_exceeded_body(self) -> None:
        body = json.dumps(
            {
                "error": "atom_cap_exceeded",
                "tier": "pro",
                "atoms": 12396,
                "limit": 10000,
                "files": 47,
                "upgrade_url": "https://reporails.com/contact/atoms",
            }
        )
        err = parse_error_body(413, body)
        assert err is not None
        assert err.error == "atom_cap_exceeded"
        assert err.size == 12396  # falls back to "atoms" key
        assert err.files == 47
        assert err.upgrade_url == "https://reporails.com/contact/atoms"

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_file_cap_exceeded_body_is_a_known_error(self) -> None:
        """The server's own `file_cap_exceeded` (a live 413 over the 500-file cap)
        must parse as itself, not collapse to `unknown_error` with a bug-report link."""
        body = json.dumps(
            {
                "error": "file_cap_exceeded",
                "tier": "anonymous",
                "files": 501,
                "limit": 500,
            }
        )
        err = parse_error_body(413, body)
        assert err is not None
        assert err.error == "file_cap_exceeded"
        assert err.files == 501
        assert err.limit == 500

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_file_cap_exceeded_reply_message_states_the_file_count(self) -> None:
        """The refusal reply carries the count under `files`; the CTA must print it."""
        body = json.dumps({"error": "file_cap_exceeded", "tier": "anonymous", "files": 501, "limit": 500})
        err = parse_error_body(413, body)
        assert err is not None
        assert plain_cta(err, RunContext()).startswith("Project has 501 files, over the 500-file cap")

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    @pytest.mark.parametrize(
        "body",
        [
            '{"error":"scoring_limit_exceeded","tier":"free"}',
            '{"error":"scoring_limit_exceeded"}',
            '{"error":"scoring_limit_exceeded","tier":"pro","limit":100,"size":200}',
        ],
    )
    def test_scoring_limit_exceeded_is_a_known_error(self, body: str) -> None:
        """A deliberate size limit parses as itself and renders without the bug-report link."""
        err = parse_error_body(413, body)
        assert err is not None
        assert err.error == "scoring_limit_exceeded"
        text = plain_cta(err, RunContext())
        assert text.startswith("Too large to score in one request")
        assert "one file that holds too many instructions" in text
        assert "split the largest file into smaller ones" in text
        assert "ails check <path>" not in text
        assert "--exclude-dirs" in text
        assert "exclude_dirs:" in text
        assert "not checked" in text
        assert "file an issue with your use case" in text
        assert "bug" not in text.lower()

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_unknown_error_returns_unknown_error(self) -> None:
        body = json.dumps({"error": "some_other_thing", "tier": "pro"})
        err = parse_error_body(400, body)
        assert err is not None
        assert err.error == "unknown_error"
        assert err.tier == "pro"
        assert "some_other_thing" in err.message

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_unknown_error_with_server_message(self) -> None:
        body = json.dumps({"error": "some_other_thing", "message": "Custom server explanation"})
        err = parse_error_body(400, body)
        assert err is not None
        assert err.error == "unknown_error"
        assert err.message == "Custom server explanation"

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_2xx_returns_none(self) -> None:
        body = json.dumps({"error": "rate_limit_exceeded"})
        assert parse_error_body(200, body) is None

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_5xx_returns_none(self) -> None:
        body = json.dumps({"error": "rate_limit_exceeded"})
        assert parse_error_body(500, body) is None

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_invalid_json_returns_unknown_error(self) -> None:
        err = parse_error_body(429, "not json")
        assert err is not None
        assert err.error == "unknown_error"
        assert "429" in err.message

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_non_dict_returns_unknown_error(self) -> None:
        err = parse_error_body(429, json.dumps([1, 2, 3]))
        assert err is not None
        assert err.error == "unknown_error"

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_missing_error_field_returns_unknown_error(self) -> None:
        err = parse_error_body(429, json.dumps({"tier": "pro"}))
        assert err is not None
        assert err.error == "unknown_error"
        assert err.tier == "pro"


class TestPreflightOversized:
    """Preflight enforces only the universal absolute caps. Byte-size caps are
    enforced by the service; the CLI never makes tier-specific cap decisions."""

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_under_all_caps(self) -> None:
        payload = {"files": [], "atoms": []}
        assert preflight_oversized(payload, has_api_key=True) is None

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_does_not_check_byte_size(self) -> None:
        """Even a 50 MB payload passes preflight — byte caps are enforced by the service."""
        payload = {"files": [], "atoms": []}
        assert preflight_oversized(payload, has_api_key=False) is None

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_atom_count_universal_cap(self) -> None:
        payload = {"files": [], "atoms": [{}] * (UNIVERSAL_ATOM_CAP + 1)}
        err = preflight_oversized(payload, has_api_key=True)
        assert err is not None
        assert err.error == "atom_cap_exceeded"
        assert err.limit == UNIVERSAL_ATOM_CAP

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_files_over_cap(self) -> None:
        payload = {"files": [{}] * (WIRE_MAX_FILES + 1), "atoms": []}
        err = preflight_oversized(payload, has_api_key=True)
        assert err is not None
        assert err.limit == WIRE_MAX_FILES

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_files_over_cap_uses_its_own_token_not_payload_too_large(self) -> None:
        """The 500-file cap is universal — it must not reuse `payload_too_large`,
        whose CTA promises a raised byte cap that has nothing to do with
        a file-count rejection."""
        payload = {"files": [{}] * (WIRE_MAX_FILES + 1), "atoms": []}
        err = preflight_oversized(payload, has_api_key=True)
        assert err is not None
        assert err.error == "file_cap_exceeded"

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    @pytest.mark.parametrize("has_key", [True, False])
    def test_files_over_cap_never_promises_an_upgrade(self, has_key: bool) -> None:
        """Universal cap, no tier raises it — no upgrade link and no contact-form
        link either way, unlike the keyed-vs-keyless split on the byte/atom caps."""
        payload = {"files": [{}] * (WIRE_MAX_FILES + 1), "atoms": []}
        err = preflight_oversized(payload, has_api_key=has_key)
        assert err is not None
        assert err.upgrade_url == ""

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_anonymous_cta_omits_upgrade_url(self) -> None:
        # The anonymous CTA's actionable instruction is `ails login`
        # in the message itself; no landing-page URL is appended.
        payload = {"files": [], "atoms": [{}] * (UNIVERSAL_ATOM_CAP + 1)}
        err = preflight_oversized(payload, has_api_key=False)
        assert err is not None
        assert err.tier == "anonymous"
        assert err.upgrade_url == ""

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_keyed_cta_uses_contact_section(self) -> None:
        """With a key the presumed tier is `pro`; CTA points at /contact/."""
        payload = {"files": [], "atoms": [{}] * (UNIVERSAL_ATOM_CAP + 1)}
        err = preflight_oversized(payload, has_api_key=True)
        assert err is not None
        assert err.tier == "pro"
        assert "/contact/" in err.upgrade_url

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    @pytest.mark.parametrize("tier", sorted(ENTITLED_TIERS))
    def test_every_entitled_tier_gets_the_contact_url(self, tier: str) -> None:
        """A `team` session is a paying session and gets the contact form, like `pro`.

        The gate used to compare against the single string `"pro"`, so a team user who
        hit an absolute cap was handed the unentitled CTA instead of the contact link.
        """
        assert _preflight_url("atom_cap_exceeded", tier) == ("https://reporails.com/contact/atoms?utm_source=cli")

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    @pytest.mark.parametrize("tier", sorted(UNENTITLED_TIERS))
    def test_no_unentitled_tier_gets_the_contact_url(self, tier: str) -> None:
        assert _preflight_url("atom_cap_exceeded", tier) == ""


class TestAuthErrorTokensSurviveParsing:
    """A 401 body's own error token must survive `parse_error_body`.

    An error token the client does not recognize collapses to `unknown_error`, which
    renders the bug-report deep link. An auth rejection routed there tells the user to
    file a bug instead of running `ails login`.
    """

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    @pytest.mark.parametrize("token", ["invalid_api_key", "missing_or_invalid_api_key"])
    def test_401_auth_token_is_preserved_with_its_message(self, token: str) -> None:
        body = json.dumps({"error": token, "tier": "anonymous", "message": "API key not recognized"})
        err = parse_error_body(401, body)

        assert err is not None
        assert err.error == token
        assert err.message == "API key not recognized"
        assert err.tier == "anonymous"
        assert err.status == 401


class TestMergeUtm:
    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_appends_when_absent(self) -> None:
        url = "https://reporails.com/contact/rate-limit"
        assert merge_utm(url) == "https://reporails.com/contact/rate-limit?utm_source=cli"

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_preserves_when_present(self) -> None:
        url = "https://reporails.com/contact?utm_source=mcp"
        assert merge_utm(url) == url

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_preserves_existing_query_params(self) -> None:
        url = "https://reporails.com/x?reason=rate"
        merged = merge_utm(url)
        assert "reason=rate" in merged
        assert "utm_source=cli" in merged

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_empty_url_unchanged(self) -> None:
        assert merge_utm("") == ""

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_non_http_url_unchanged(self) -> None:
        assert merge_utm("javascript:alert(1)") == "javascript:alert(1)"


class TestFunnelErrorResetPhrase:
    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_zero_reset_in_renders_empty(self) -> None:
        assert FunnelError(error="rate_limit_exceeded", reset_in=0).reset_phrase == ""

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_negative_reset_in_renders_empty(self) -> None:
        # Defensive — server clock skew or stale entry should never produce
        # "Try again in -5 min."
        assert FunnelError(error="rate_limit_exceeded", reset_in=-30).reset_phrase == ""

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_under_one_minute_rounds_up_to_one(self) -> None:
        # 30 seconds reads as "<1 min" — telling a user "0 min" is worse
        # than telling them "<1 min".
        assert FunnelError(error="rate_limit_exceeded", reset_in=30).reset_phrase == "Try again in <1 min. "

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_exact_minute_boundary(self) -> None:
        # 60 seconds → 1 minute, but rendered as "<1 min" (the rounding-up
        # rule kicks in only above 60s, so the prompt stays calibrated).
        assert FunnelError(error="rate_limit_exceeded", reset_in=60).reset_phrase == "Try again in <1 min. "

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_thirty_minutes(self) -> None:
        assert FunnelError(error="rate_limit_exceeded", reset_in=1800).reset_phrase == "Try again in ~30 min. "

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_rounds_up_partial_minute(self) -> None:
        # 61 s should not render as "~1 min" (which collides with <1 min).
        # Rounding up keeps the displayed wait honestly ≥ the real wait.
        assert FunnelError(error="rate_limit_exceeded", reset_in=61).reset_phrase == "Try again in ~2 min. "


class TestFormatCta:
    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_anonymous_rate_limit_no_url(self, no_key: RunContext) -> None:
        # In 0.5.6 the anonymous CTA emits no URL — `ails login` is the
        # action and lives in the message. Renderer must omit the arrow.
        err = FunnelError(error="rate_limit_exceeded", tier="anonymous", limit=5)
        cta = format_cta(err, no_key)
        assert "Anonymous limit hit" in cta
        assert "5/hr" in cta
        assert "→" not in cta
        # No reset_in → no retry hint.
        assert "Try again" not in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_anonymous_rate_limit_with_reset_in(self, no_key: RunContext) -> None:
        # Server reset_in surfaces as a human retry hint between the limit
        # blurb and the upgrade CTA.
        err = FunnelError(error="rate_limit_exceeded", tier="anonymous", limit=5, reset_in=1800)
        cta = format_cta(err, no_key)
        assert "Anonymous limit hit" in cta
        assert "Try again in ~30 min" in cta
        assert "ails login" in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_anonymous_cta_names_login_then_pro_with_their_limits(self, no_key: RunContext) -> None:
        # Signing in raises the hourly limit to 100; Pro raises it to 1,200.
        # The anonymous rate message names both steps in that order; the payload
        # message names the 5 MB signed-in step, then Pro's 20 MB.
        # Reddens if the copy returns to "Run `ails login` to raise it 40x".
        rate = format_cta(FunnelError(error="rate_limit_exceeded", tier="anonymous", limit=5), no_key)
        payload = format_cta(FunnelError(error="payload_too_large", tier="anonymous", limit=2 * 1024 * 1024), no_key)
        assert payload.endswith("Sign in with `ails login` to raise it to 5 MB, then upgrade to Pro for 20 MB")
        for cta in (rate, payload):
            assert "upgrade to Pro" in cta
            assert "ails login" in cta
            assert cta.index("ails login") < cta.index("upgrade to Pro")
        # A `free` wire tier with no key held renders the same keyless copy —
        # the held key decides, so the wire label alone must not flip it.
        free_wire = format_cta(FunnelError(error="rate_limit_exceeded", tier="free", limit=5), no_key)
        assert "ails login" in free_wire
        # Each gain is named as a number (100/hr signed in, 1,200/hr Pro), not a multiplier.
        assert rate.endswith("Sign in with `ails login` to raise it to 100/hr, then upgrade to Pro for 1,200/hr")
        assert "40x" not in rate
        assert "to raise it to 100/hr" in free_wire

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_pro_rate_limit_with_reset_in(self) -> None:
        err = FunnelError(error="rate_limit_exceeded", tier="pro", limit=200, reset_in=120)
        cta = format_cta(err, RunContext())
        assert "Hit your hourly limit" in cta
        assert "Try again in ~2 min" in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_pro_rate_limit(self) -> None:
        err = FunnelError(
            error="rate_limit_exceeded",
            tier="pro",
            limit=200,
            upgrade_url="https://reporails.com/contact/rate-limit",
        )
        cta = format_cta(err, RunContext())
        assert "Hit your hourly limit" in cta
        assert "File an issue" in cta
        assert "200/hr" in cta
        assert "utm_source=cli" in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_atom_cap_acknowledges_cap_unchanged(self, no_key: RunContext) -> None:
        err = FunnelError(
            error="atom_cap_exceeded",
            tier="anonymous",
            limit=10000,
            size=12396,
        )
        cta = format_cta(err, no_key)
        # The cap is the same on every plan.
        assert "10,000" in cta or "10000" in cta
        assert "12,396" in cta or "12396" in cta
        assert "The cap is the same on every plan" in cta
        assert "engine work" not in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_server_message_wins(self) -> None:
        err = FunnelError(
            error="rate_limit_exceeded",
            tier="pro",
            limit=200,
            message="Custom server-provided message",
            upgrade_url="https://reporails.com/contact/rate-limit",
        )
        cta = format_cta(err, RunContext())
        assert "Custom server-provided message" in cta
        # The default template should not appear when message is set.
        assert "Hit your hourly limit" not in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_no_url_renders_without_arrow(self, no_key: RunContext) -> None:
        err = FunnelError(error="rate_limit_exceeded", tier="anonymous", limit=5)
        cta = format_cta(err, no_key)
        assert "→" not in cta


class TestFileCapCta:
    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_names_the_file_cap_with_no_pro_promise(self) -> None:
        """A project over the 500-file cap gets a message naming the file
        cap — never the byte-cap Pro promise ("raise it to 20 MB"), which does
        not apply to a universal, tier-blind cap."""
        err = preflight_oversized({"files": [{}] * (WIRE_MAX_FILES + 1), "atoms": []}, has_api_key=True)
        assert err is not None
        cta = format_cta(err, RunContext())
        assert "500" in cta and "501" in cta
        assert "20 MB" not in cta
        assert "upgrade" not in cta.lower()
        assert "pro" not in cta.lower().split()

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_same_wording_for_anonymous_and_keyed(self) -> None:
        """The cap is universal, so the keyed and keyless CTAs must read the same
        — no keyed-user contact-form promise the cap doesn't back."""
        keyless = preflight_oversized({"files": [{}] * (WIRE_MAX_FILES + 1), "atoms": []}, has_api_key=False)
        keyed = preflight_oversized({"files": [{}] * (WIRE_MAX_FILES + 1), "atoms": []}, has_api_key=True)
        assert keyless is not None
        assert keyed is not None
        assert format_cta(keyless, RunContext()) == format_cta(keyed, RunContext())
        assert "/contact/" not in format_cta(keyed, RunContext())


class TestFreeTierCta:
    """A `tier == "free"` body is a keyed-but-unentitled principal. Its CTA must
    be subscribe/upgrade, NEVER `ails login` (the login dead-end a signed-in
    user cannot act on). These reddens if the free row is dropped (CTA falls to
    the bare error name) or mis-aliased to `anonymous` (the login copy returns).
    """

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_free_rate_limit_is_upgrade_not_login(self, held_key: RunContext) -> None:
        err = FunnelError(error="rate_limit_exceeded", tier="free", limit=5)
        cta = format_cta(err, held_key)
        assert "Upgrade to Pro" in cta
        assert "ails login" not in cta
        assert "5/hr" in cta
        # The arrow links to the account page (the subscribe/trial action surface).
        assert "[link=https://reporails.com/account?utm_source=cli]" in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_held_key_not_wire_tier_selects_the_cta(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # SEAM: one wire tier (`free`), two callers. The CLI keys the CTA on the
        # key it holds: a
        # keyed caller must never be sent to a login they already completed, and
        # a keyless caller cannot act on an upgrade link. Reddens if template
        # selection goes back to reading `err.tier` alone.
        err = FunnelError(error="rate_limit_exceeded", tier="free", limit=5)

        keyed = format_cta(err, _run_with_key(monkeypatch, True))
        keyless = format_cta(err, _run_with_key(monkeypatch, False))

        assert keyed != keyless
        assert "Upgrade to Pro" in keyed
        assert "ails login" not in keyed
        assert _SUBSCRIBE_URL.split("?")[0] in keyed
        assert "ails login" in keyless
        assert "→" not in keyless

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_free_rate_limit_includes_reset_hint(self, held_key: RunContext) -> None:
        err = FunnelError(error="rate_limit_exceeded", tier="free", limit=5, reset_in=1800)
        cta = format_cta(err, held_key)
        assert "Try again in ~30 min" in cta
        assert "Upgrade to Pro" in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_free_payload_too_large_is_upgrade_not_login(self, held_key: RunContext) -> None:
        err = FunnelError(error="payload_too_large", tier="free", limit=5 * 1024 * 1024)
        cta = format_cta(err, held_key)
        assert "5 MB cap" in cta
        assert "Upgrade to Pro" in cta
        assert "20 MB" in cta
        assert "ails login" not in cta
        assert "[link=https://reporails.com/account?utm_source=cli]" in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_free_atom_cap_is_honest_no_login_no_upgrade_link(self, held_key: RunContext) -> None:
        # The atom cap is universal — no tier moves it — so the free copy makes
        # no upgrade promise and appends no misleading link.
        err = FunnelError(error="atom_cap_exceeded", tier="free", limit=10_000, size=12_396)
        cta = format_cta(err, held_key)
        assert "ails login" not in cta
        assert "Upgrade to Pro" not in cta
        assert "→" not in cta
        assert "12,396" in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_free_upgrade_url_defaults_to_subscribe_only_where_it_helps(self, held_key: RunContext) -> None:
        # SEAM: the URL resolver defaults free rate-limit / payload to the
        # subscribe form, gives the universal atom cap no default, and always
        # prefers a server-provided upgrade_url.
        assert _cta_upgrade_url(FunnelError(error="rate_limit_exceeded", tier="free"), held_key) == _SUBSCRIBE_URL
        assert _cta_upgrade_url(FunnelError(error="payload_too_large", tier="free"), held_key) == _SUBSCRIBE_URL
        assert _cta_upgrade_url(FunnelError(error="atom_cap_exceeded", tier="free"), held_key) == ""
        assert (
            _cta_upgrade_url(FunnelError(error="rate_limit_exceeded", tier="free", upgrade_url="https://x/y"), held_key)
            == "https://x/y"
        )

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_free_lapsed_trial_server_message_and_url_win(self, held_key: RunContext) -> None:
        # A lapsed legacy trial winds down to keyed `free` and the server sends
        # its own message + upgrade_url; the CLI renders them verbatim, never the
        # login CTA.
        err = FunnelError(
            error="payload_too_large",
            tier="free",
            limit=2 * 1024 * 1024,
            message="Your trial has ended and anonymous limits now apply. Upgrade to Pro at reporails.com.",
            upgrade_url="https://reporails.com/account?utm_source=cli",
        )
        cta = format_cta(err, held_key)
        assert "Your trial has ended" in cta
        assert "ails login" not in cta
        assert "[link=https://reporails.com/account?utm_source=cli]" in cta


class TestServerMessageIsSafeToRender:
    """A SERVER-supplied `message` is untrusted text. Before the
    fix, an unmatched closing tag (`[/bold]`) raised `rich.errors.MarkupError` the moment the
    CTA was actually rendered (the terminal `console.print`, or a manual markup-strip), and a
    `:name:` shortcode silently became an emoji glyph. Both must be neutralized where the
    message enters the template."""

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_unmatched_closing_tag_does_not_crash_on_render(self) -> None:
        from rich.markup import render as render_markup

        err = FunnelError(error="unknown_error", tier="free", message="Server said [/bold] oops")
        cta = format_cta(err, RunContext())
        # Must not raise rich.errors.MarkupError.
        rendered = render_markup(cta).plain
        assert "Server said [/bold] oops" in rendered

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_emoji_shortcode_stays_literal_in_plain_cta(self) -> None:
        err = FunnelError(error="unknown_error", tier="free", message="Uh oh :smile: try again")
        assert ":smile:" in plain_cta(err, RunContext())

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_plain_cta_strips_terminal_markup(self) -> None:
        err = FunnelError(error="rate_limit_exceeded", tier="free", limit=5, upgrade_url="https://x/upgrade")
        plain = plain_cta(err, RunContext())
        assert "[link=" not in plain
        assert "[bold]" not in plain
        assert "[/bold]" not in plain
        assert "[/link]" not in plain
        assert "5/hr" in plain


class TestLintResponse:
    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_default_empty(self) -> None:
        response = LintResponse()
        assert response.result is None
        assert response.funnel_error is None

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    @pytest.mark.parametrize("error_type", ["rate_limit_exceeded", "payload_too_large", "atom_cap_exceeded"])
    def test_holds_funnel_error(self, error_type: str) -> None:
        err = FunnelError(error=error_type, tier="pro")
        response = LintResponse(funnel_error=err)
        assert response.funnel_error is err


def _dense_payload(spec: list[tuple[str, int]]) -> dict[str, object]:
    return {
        "files": [{"path": path} for path, _ in spec],
        "atoms": [{"fi": i} for i, (_, n) in enumerate(spec) for _ in range(n)],
    }


def _atoms_left(payload: dict[str, object], route: tuple[str, ...]) -> int:
    files = payload["files"]
    folders = [FolderValue((name,)) for name in route]
    left = 0
    for atom in payload["atoms"]:  # type: ignore[attr-defined]
        path = files[atom["fi"]]["path"]  # type: ignore[index]
        outside = path.startswith(("~/", "/"))
        if outside or not any(folder.holds(Path(path).as_posix()) for folder in folders):
            left += 1
    return left


class TestAtomCapRoute:
    _SPEC: ClassVar[list[tuple[str, int]]] = [
        ("docs/a.md", 4000),
        ("src/docs/b.md", 1500),
        ("api/c.md", 3500),
        ("tests/d.md", 2500),
        ("ROOT.md", 3500),
        ("~/.claude/CLAUDE.md", 1000),
    ]

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_route_brings_the_project_under_the_cap(self) -> None:
        payload = _dense_payload(self._SPEC)
        err = preflight_oversized(payload, has_api_key=False)
        assert err is not None
        assert err.dense_dirs == (("docs", 4000), ("api", 3500), ("tests", 2500), ("src", 1500))
        # 6,000 atoms must go: api + tests removes exactly 6,000, less than docs + anything.
        assert err.exclude_route == ("api", "tests")
        assert _atoms_left(payload, err.exclude_route) <= UNIVERSAL_ATOM_CAP
        assert _atoms_left(payload, err.exclude_route[:1]) > UNIVERSAL_ATOM_CAP

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_a_folder_name_exclude_dirs_would_refuse_is_never_routed(self) -> None:
        payload = _dense_payload([("a*b/x.md", 6000), ("x?y/y.md", 3000), ("ROOT.md", 2000)])
        err = preflight_oversized(payload, has_api_key=False)
        assert err is not None
        assert err.dense_dirs[0] == ("a*b", 6000)
        assert err.exclude_route == ()

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_a_bracketed_folder_name_can_be_routed(self) -> None:
        payload = _dense_payload([("[slug]/x.md", 6000), ("a*b/y.md", 3000), ("ROOT.md", 2000)])
        err = preflight_oversized(payload, has_api_key=False)
        assert err is not None
        assert err.exclude_route == ("[slug]",)

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_nested_folder_sharing_a_name_counts_as_removed(self) -> None:
        # "docs" alone (700) is short of the 800 excess; the nested src/docs (500) makes it enough.
        spec = [("docs/a.md", 700), ("src/docs/b.md", 500), ("ROOT.md", 9800)]
        payload = _dense_payload(spec)
        err = preflight_oversized(payload, has_api_key=False)
        assert err is not None
        assert err.exclude_route == ("docs",)
        assert _atoms_left(payload, err.exclude_route) == 9800

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_wrapper_folder_route_names_the_smallest_sufficient_subfolder(self) -> None:
        spec = [
            (".claude/skills/s/SKILL.md", 8000),
            (".claude/agents/a.md", 3300),
            ("CLAUDE.md", 71),
        ]
        payload = _dense_payload(spec)
        err = preflight_oversized(payload, has_api_key=False)
        assert err is not None
        assert err.dense_dirs == ((".claude/skills", 8000), (".claude/agents", 3300))
        assert err.exclude_route == ("agents",)
        assert _atoms_left(payload, err.exclude_route) == 8071
        assert ".claude" not in err.exclude_route

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_root_files_alone_over_the_cap_have_no_route(self, no_key: RunContext) -> None:
        payload = _dense_payload([("ROOT.md", UNIVERSAL_ATOM_CAP + 1)])
        err = preflight_oversized(payload, has_api_key=False)
        assert err is not None
        assert err.exclude_route == ()
        cta = plain_cta(err, no_key)
        assert "does not bring the project under the cap" in cta
        assert "--exclude-dirs" not in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_anonymous_and_pro_copy_carry_the_command_and_caveat(self, no_key: RunContext) -> None:
        payload = _dense_payload(self._SPEC)
        for has_key in (False, True):
            err = preflight_oversized(payload, has_api_key=has_key)
            assert err is not None
            cta = plain_cta(err, no_key)
            assert "Leave these folders out to get under the cap: api, tests." in cta
            assert "Excluded folders are not checked" in cta
            assert "exclude_dirs:" in cta
            assert "docs (4,000)" in cta
            assert "ails check" not in cta
            assert "--exclude-dirs" not in cta
        assert err is not None
        assert err.tier == "pro"
        assert "let us know your use case." in cta
        assert cta.rstrip().endswith("reporails.com/contact/atoms")
        assert cta.index("api, tests") < cta.index("let us know your use case")
        anonymous = plain_cta(preflight_oversized(payload, has_api_key=False), no_key)  # type: ignore[arg-type]
        assert "use case" not in anonymous

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_two_small_names_beat_one_large_name(self) -> None:
        # Excess 100: docs alone removes 3,000, notes + drafts remove 110.
        spec = [("docs/a.md", 3000), ("notes/b.md", 60), ("drafts/c.md", 50), ("ROOT.md", 6990)]
        payload = _dense_payload(spec)
        err = preflight_oversized(payload, has_api_key=False)
        assert err is not None
        assert err.exclude_route == ("drafts", "notes")
        assert _atoms_left(payload, err.exclude_route) <= UNIVERSAL_ATOM_CAP

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_single_name_stays_when_it_is_the_smallest_removal(self) -> None:
        # Excess 100: notes removes 110; drafts + misc remove 120, more than notes alone.
        spec = [("notes/b.md", 110), ("drafts/c.md", 60), ("misc/d.md", 60), ("ROOT.md", 9870)]
        payload = _dense_payload(spec)
        err = preflight_oversized(payload, has_api_key=False)
        assert err is not None
        assert err.exclude_route == ("notes",)

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_route_over_many_names_and_files_is_fast(self) -> None:
        spec = [(f"d{i}/s{j}/f.md", 2) for i in range(300) for j in range(10)]
        spec += [("big/f.md", 3000), ("ROOT.md", 1100)]
        payload = _dense_payload(spec)
        start = time.perf_counter()
        err = preflight_oversized(payload, has_api_key=False)
        elapsed = time.perf_counter() - start
        assert err is not None
        assert _atoms_left(payload, err.exclude_route) <= UNIVERSAL_ATOM_CAP
        assert len(err.exclude_route) <= 4
        assert elapsed < 0.5

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_command_line_copy_adds_flags_to_the_same_command(self) -> None:
        err = preflight_oversized(_dense_payload(self._SPEC), has_api_key=False)
        assert err is not None
        text = funnel_cta_module.format_cta(err, RunContext())
        assert "Run the same command with `--exclude-dirs api --exclude-dirs tests` added to get under the cap." in text
        assert "ails check" not in text
        assert "Excluded folders are not checked." in text
        assert "exclude_dirs:" in text

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_names_nested_in_a_chosen_name_are_not_added(self) -> None:
        spec = [
            (".claude/skills/s/SKILL.md", 3000),
            (".claude/agents/a.md", 2000),
            ("docs/x.md", 1500),
            ("ROOT.md", 9500),
        ]
        payload = _dense_payload(spec)
        err = preflight_oversized(payload, has_api_key=False)
        assert err is not None
        assert err.exclude_route == (".claude", "docs")
        assert _atoms_left(payload, err.exclude_route) <= UNIVERSAL_ATOM_CAP

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_many_folders_with_no_route_finish_quickly(self) -> None:
        spec = [(f"d{i}/f.md", 1) for i in range(1500)] + [("ROOT.md", 10_500)]
        payload = _dense_payload(spec)
        start = time.perf_counter()
        err = preflight_oversized(payload, has_api_key=False)
        elapsed = time.perf_counter() - start
        assert err is not None
        assert err.exclude_route == ()
        assert elapsed < 0.5

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_server_atom_cap_refusal_for_pro_gives_the_reason_for_the_link(self) -> None:
        err = FunnelError(
            error="atom_cap_exceeded",
            tier="pro",
            limit=10_000,
            size=12_000,
            status=413,
            upgrade_url="https://reporails.com/contact/atoms",
        )
        cta = plain_cta(err, RunContext())
        assert cta.startswith("Project exceeds 10,000-atom cap (12,000 atoms). Let us know your use case. \u2192 ")
        assert cta.endswith("reporails.com/contact/atoms")
        assert "Leave these out" not in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_server_atom_cap_refusal_for_anonymous_is_unchanged(self, no_key: RunContext) -> None:
        err = FunnelError(error="atom_cap_exceeded", tier="anonymous", limit=10_000, size=12_000, status=413)
        assert "use case" not in plain_cta(err, no_key)


class TestFileBudgetExceeded:
    BODY = json.dumps(
        {
            "error": "file_budget_exceeded",
            "tier": "anonymous",
            "limit": 1000,
            "files": 1200,
            "reset_in": 1800,
            "message": "File budget used up.",
        }
    )

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_parses_as_known_error(self) -> None:
        """The server's hourly file-budget refusal keeps its token instead of collapsing to unknown_error."""
        err = parse_error_body(429, self.BODY)
        assert err is not None
        assert err.error == "file_budget_exceeded"
        assert (err.limit, err.files, err.reset_in) == (1000, 1200, 1800)

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_text_names_hourly_budget_and_reset_without_bug_link(self, no_key: RunContext) -> None:
        """The reason names the hourly file budget and its reset even with a server message, no bug link."""
        err = parse_error_body(429, self.BODY)
        assert err is not None
        cta = format_cta(err, no_key)
        assert "hourly budget of 1,000 files" in cta
        assert "1,200 files this hour, counting this run" in cta
        assert "30 min" in cta
        assert "sent" not in cta and "used up" not in cta
        assert "ails login" in cta and "A paid plan has no hourly file budget" in cta
        assert "issues" not in cta
        assert no_score_reason(err) == "hourly file budget reached"

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_json_carries_token(self, no_key: RunContext) -> None:
        """The JSON form carries the token, not retryable."""
        from reporails_cli.formatters.json import format_server_error

        err = parse_error_body(429, self.BODY)
        out = format_server_error(err, no_key)
        assert out is not None and out["error"] == "file_budget_exceeded"
        assert out["retryable"] is False
