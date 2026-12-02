"""Tests for funnel error parsing (policy.preflight) and CTA rendering (formatters.text.funnel_cta)."""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

import pytest

from reporails_cli.core.platform.dto.diagnostics import (
    FunnelError,
)
from reporails_cli.core.platform.dto.exclusion import FolderValue
from reporails_cli.core.platform.policy.preflight import (
    WIRE_MAX_FILES,
    preflight_oversized,
)
from reporails_cli.formatters.text.funnel_cta import (
    _SUBSCRIBE_URL,
    BUG_REPORT_NEW_URL,
    BUG_REPORT_URL,
    _cta_upgrade_url,
    format_bug_report_url,
    format_cta,
    merge_utm,
    plain_cta,
)


@pytest.fixture
def no_key() -> bool:
    """The API-key answer of a keyless caller."""
    return False


@pytest.fixture
def held_key() -> bool:
    """The API-key answer of a caller holding an API key."""
    return True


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
    def test_anonymous_rate_limit_no_url(self, no_key: bool) -> None:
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
    def test_anonymous_rate_limit_with_reset_in(self, no_key: bool) -> None:
        # Server reset_in surfaces as a human retry hint between the limit
        # blurb and the upgrade CTA.
        err = FunnelError(error="rate_limit_exceeded", tier="anonymous", limit=5, reset_in=1800)
        cta = format_cta(err, no_key)
        assert "Anonymous limit hit" in cta
        assert "Try again in ~30 min" in cta
        assert "ails login" in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_anonymous_cta_names_login_then_pro_with_their_limits(self, no_key: bool) -> None:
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
        cta = format_cta(err, False)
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
        cta = format_cta(err, False)
        assert "Hit your hourly limit" in cta
        assert "File an issue" in cta
        assert "200/hr" in cta
        assert "utm_source=cli" in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_atom_cap_acknowledges_cap_unchanged(self, no_key: bool) -> None:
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
        cta = format_cta(err, False)
        assert "Custom server-provided message" in cta
        # The default template should not appear when message is set.
        assert "Hit your hourly limit" not in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_no_url_renders_without_arrow(self, no_key: bool) -> None:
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
        cta = format_cta(err, False)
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
        assert format_cta(keyless, False) == format_cta(keyed, False)
        assert "/contact/" not in format_cta(keyed, False)


class TestFreeTierCta:
    """A `tier == "free"` body is a keyed-but-unentitled principal. Its CTA must
    be subscribe/upgrade, NEVER `ails login` (the login dead-end a signed-in
    user cannot act on). These reddens if the free row is dropped (CTA falls to
    the bare error name) or mis-aliased to `anonymous` (the login copy returns).
    """

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_free_rate_limit_is_upgrade_not_login(self, held_key: bool) -> None:
        err = FunnelError(error="rate_limit_exceeded", tier="free", limit=5)
        cta = format_cta(err, held_key)
        assert "Upgrade to Pro" in cta
        assert "ails login" not in cta
        assert "5/hr" in cta
        # The arrow links to the account page (the subscribe/trial action surface).
        assert "[link=https://reporails.com/account?utm_source=cli]" in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_held_key_not_wire_tier_selects_the_cta(self) -> None:
        # SEAM: one wire tier (`free`), two callers. The CLI keys the CTA on the
        # key it holds: a
        # keyed caller must never be sent to a login they already completed, and
        # a keyless caller cannot act on an upgrade link. Reddens if template
        # selection goes back to reading `err.tier` alone.
        err = FunnelError(error="rate_limit_exceeded", tier="free", limit=5)

        keyed = format_cta(err, True)
        keyless = format_cta(err, False)

        assert keyed != keyless
        assert "Upgrade to Pro" in keyed
        assert "ails login" not in keyed
        assert _SUBSCRIBE_URL.split("?")[0] in keyed
        assert "ails login" in keyless
        assert "→" not in keyless

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_free_rate_limit_includes_reset_hint(self, held_key: bool) -> None:
        err = FunnelError(error="rate_limit_exceeded", tier="free", limit=5, reset_in=1800)
        cta = format_cta(err, held_key)
        assert "Try again in ~30 min" in cta
        assert "Upgrade to Pro" in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_free_payload_too_large_is_upgrade_not_login(self, held_key: bool) -> None:
        err = FunnelError(error="payload_too_large", tier="free", limit=5 * 1024 * 1024)
        cta = format_cta(err, held_key)
        assert "5 MB cap" in cta
        assert "Upgrade to Pro" in cta
        assert "20 MB" in cta
        assert "ails login" not in cta
        assert "[link=https://reporails.com/account?utm_source=cli]" in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_free_atom_cap_is_honest_no_login_no_upgrade_link(self, held_key: bool) -> None:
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
    def test_free_upgrade_url_defaults_to_subscribe_only_where_it_helps(self, held_key: bool) -> None:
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
    def test_free_lapsed_trial_server_message_and_url_win(self, held_key: bool) -> None:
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
        cta = format_cta(err, False)
        # Must not raise rich.errors.MarkupError.
        rendered = render_markup(cta).plain
        assert "Server said [/bold] oops" in rendered

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_emoji_shortcode_stays_literal_in_plain_cta(self) -> None:
        err = FunnelError(error="unknown_error", tier="free", message="Uh oh :smile: try again")
        assert ":smile:" in plain_cta(err, False)

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_plain_cta_strips_terminal_markup(self) -> None:
        err = FunnelError(error="rate_limit_exceeded", tier="free", limit=5, upgrade_url="https://x/upgrade")
        plain = plain_cta(err, False)
        assert "[link=" not in plain
        assert "[bold]" not in plain
        assert "[/bold]" not in plain
        assert "[/link]" not in plain
        assert "5/hr" in plain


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
    def test_server_atom_cap_refusal_for_pro_gives_the_reason_for_the_link(self) -> None:
        err = FunnelError(
            error="atom_cap_exceeded",
            tier="pro",
            limit=10_000,
            size=12_000,
            status=413,
            upgrade_url="https://reporails.com/contact/atoms",
        )
        cta = plain_cta(err, False)
        assert cta.startswith("Project exceeds 10,000-atom cap (12,000 atoms). Let us know your use case. \u2192 ")
        assert cta.endswith("reporails.com/contact/atoms")
        assert "Leave these out" not in cta

    @pytest.mark.unit
    @pytest.mark.subsys_funnel
    def test_server_atom_cap_refusal_for_anonymous_is_unchanged(self, no_key: bool) -> None:
        err = FunnelError(error="atom_cap_exceeded", tier="anonymous", limit=10_000, size=12_000, status=413)
        assert "use case" not in plain_cta(err, no_key)
