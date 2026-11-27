"""Conversion-CTA rendering for funnel errors.

Turns a `FunnelError` into the assessment-box CTA string and the bug-report
exit-ramp URL. Copy strings live here; their authoring rationale is kept out of
the shipped tarball.
"""

from __future__ import annotations

import shlex
import sys
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from rich.markup import escape as escape_markup
from rich.markup import render as render_markup

from reporails_cli.core.platform.dto.diagnostics import (
    DEFAULT_RETRY_AFTER_S,
    OFFLINE_REQUESTED,
    UNENTITLED_TIERS,
    FunnelError,
)
from reporails_cli.core.platform.utils.version import installed_version

if TYPE_CHECKING:
    from reporails_cli.core.platform.config.run_context import RunContext

# URL schemes the terminal renders as a clickable link.
LINK_SCHEMES = ("https://", "http://")

BUG_REPORT_URL = "https://github.com/reporails/cli/issues"
BUG_REPORT_NEW_URL = "https://github.com/reporails/cli/issues/new"

# The subscribe/upgrade landing for a keyed-but-unentitled (`free`) principal —
# the account page, where the subscribe action lives.
_SUBSCRIBE_URL = "https://reporails.com/account?utm_source=cli"

# The one line an unpaid run adds in place of per-finding remedies, and the link that follows it.
UNPAID_PITCH_LINE = "  Pro adds the remedies and the order to apply them."

# The Pro line that tells a user of any other coding agent how to run the rewrite.
OTHER_AGENT_HEAL_TEXT = "in another coding agent, ask it to run the reporails heal."

# The Pro line under a check: how to fix the findings.
PRO_HEAL_FOOTER_LINE = (
    "  [dim]Fix them: [bold]ails install[/bold], then ask your coding agent to run the reporails heal.[/dim]"
)


def upgrade_link() -> str:
    """The `Upgrade to Pro` link to the account page, as Rich markup."""
    return f"[link={_SUBSCRIBE_URL}][bold]Upgrade to Pro[/bold] reporails.com/account[/link]"


def upgrade_link_line() -> str:
    """The `→ Upgrade to Pro` line pointing at the account page, as Rich markup."""
    return f"  \u2192 {upgrade_link()}"


# Free-tier rejections where subscribing genuinely lifts the cap, so the CTA
# carries the subscribe link. The atom cap is universal (no tier moves it), so
# it is deliberately excluded — its copy makes no subscribe promise.
_FREE_SUBSCRIBE_ERRORS = {"rate_limit_exceeded", "payload_too_large", "file_budget_exceeded"}


# Why a refused run carries no score, by error code. Any other error means the server was
# unreachable or broken, so the score is simply unavailable.
_REFUSAL_REASONS = {
    "rate_limit_exceeded": "hourly limit reached",
    "payload_too_large": "project over your plan's size cap",
    "atom_cap_exceeded": "project over the size cap",
    "file_cap_exceeded": "project over the size cap",
    "file_budget_exceeded": "hourly file budget reached",
    "scoring_limit_exceeded": "project too large to score",
    OFFLINE_REQUESTED: "local checks only",
}


def no_score_reason(err: object) -> str:
    """The few words after `n/a` on the Quality line when a run has no score."""
    if isinstance(err, FunnelError):
        return _REFUSAL_REASONS.get(err.error, "server diagnostics unavailable")
    return "server diagnostics unavailable"


def _cta_tier(err: FunnelError, run: RunContext) -> str:
    """Return the tier key for template + URL selection.

    The copy depends on whether the caller already holds a key, not on the wire
    label alone. A keyless caller must be told to sign in first; a keyed caller must not be
    sent to a login they already completed. So an unentitled wire tier resolves
    to ``free`` when a key is held and ``anonymous`` when none is, and every
    other wire tier (``pro``) passes through. A key is held when `run` has an API key (env override or
    stored credentials).
    """
    # For an unentitled tier the copy that converts depends on whether the caller can already act
    # on an upgrade link.
    if err.tier in UNENTITLED_TIERS or not err.tier:
        return "free" if run.has_api_key() else "anonymous"
    return err.tier


def _cta_upgrade_url(err: FunnelError, run: RunContext) -> str:
    """Return the URL for the CTA arrow.

    Prefers the server-provided ``upgrade_url``. When absent, a keyed-``free``
    rate-limit or payload rejection defaults to the subscribe form; every other
    case has no default (renders without an arrow).
    """
    if err.upgrade_url:
        return err.upgrade_url
    if _cta_tier(err, run) == "free" and err.error in _FREE_SUBSCRIBE_ERRORS:
        return _SUBSCRIBE_URL
    return err.support_url


def format_bug_report_url(err: FunnelError) -> str:
    """Return the GitHub-issues URL for the bug-report exit ramp.

    For ``unknown_error`` (an unrecognized 4xx body or a transport failure that
    surfaced as "actual error") we deep-link to ``/issues/new`` with the title
    and a triage-ready body prefilled, so the user lands one click + a few
    lines from a filed issue. For known funnel errors (rate limit, payload too
    large) we return the plain ``/issues`` index — those are usage signals,
    not bug reports, and a deep link would invite spurious "feature request"
    issues.
    """
    if err.error != "unknown_error" or not err.message:
        return BUG_REPORT_URL

    title = f"[CLI] {err.message}"
    body = (
        "## What happened\n\n"
        f"{err.message}\n\n"
        "## Environment\n\n"
        f"- reporails-cli: {installed_version()}\n"
        f"- OS: {sys.platform}\n"
        f"- Python: {sys.version.split()[0]}\n\n"
        "## Steps to reproduce\n\n"
        "<please describe the command you ran and the project shape>\n"
    )
    params = urlencode({"title": title, "body": body, "labels": "bug"})
    return f"{BUG_REPORT_NEW_URL}?{params}"


def merge_utm(url: str) -> str:
    """Append utm_source=cli to URL query string when absent."""
    if not url or not url.startswith(LINK_SCHEMES):
        return url
    parts = urlsplit(url)
    params = dict(parse_qsl(parts.query, keep_blank_values=True))
    if "utm_source" in params:
        return url
    params["utm_source"] = "cli"
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(params), parts.fragment))


def format_cta(err: FunnelError, run: RunContext, *, command_line: bool = True) -> str:
    """Render the assessment-box CTA for a funnel error.

    A server-supplied ``err.message`` is escaped (`rich.markup.escape`) before it enters
    the template: the server body is untrusted text, and an unescaped `[/bold]`-shaped
    fragment or bracket run raises `rich.errors.MarkupError` the moment this string is
    actually rendered — by `console.print` in the terminal CTA (`display.py::_render_funnel_cta`)
    or by `plain_cta`'s markup-strip below. Escaping here is the single point both paths
    render safely from.

    `command_line` is False for a caller with no command to add flags to (JSON and MCP text): an
    over-cap refusal then names the config key instead of a flag.
    """

    if err.retryable:
        return retry_text(err)
    url = merge_utm(_cta_upgrade_url(err, run))
    if err.message and err.error not in _LOCAL_TEMPLATE_ERRORS:
        return _with_url(escape_markup(err.message), url)
    tier = _cta_tier(err, run)
    template = _CTA_TEMPLATES.get((err.error, tier)) or _CTA_TEMPLATES.get((err.error, "*"))
    if template is None:
        return _with_url(f"{err.error.replace('_', ' ').capitalize()}.", url)
    text = template.format(err=err)
    if err.error == "atom_cap_exceeded":
        if err.status is None:
            text += _atom_cap_route(err, tier, command_line)
        elif tier == "pro":
            text += " Let us know your use case."
    return _with_url(text, url)


def _atom_cap_route(err: FunnelError, tier: str, command_line: bool = True) -> str:
    """The lines after an over-cap refusal's first sentence: densest folders, folders to leave out, caveats.

    With a command line the route says to run the same command with the flags added; without one it
    names the folders and points at `exclude_dirs:` in `.ails/config.yml`.
    """

    lines = []
    if err.dense_dirs:
        dense = ", ".join(f"{escape_markup(name)} ({n:,})" for name, n in err.dense_dirs)
        lines.append(f"Densest folders, in atoms: {dense}.")
    if err.exclude_route:
        if command_line:
            flags = " ".join(f"--exclude-dirs {shlex.quote(name)}" for name in err.exclude_route)
            lines.append(f"Run the same command with `{escape_markup(flags)}` added to get under the cap.")
        else:
            names = ", ".join(escape_markup(name) for name in err.exclude_route)
            lines.append(f"Leave these folders out to get under the cap: {names}.")
        lines.append("Excluded folders are not checked.")
        lines.append("Add them to `exclude_dirs:` in `.ails/config.yml` to skip them on every run.")
    else:
        lines.append("Leaving folders out does not bring the project under the cap.")
    if tier == "pro":
        lines.append("If you need the whole project checked, let us know your use case.")
    return "".join(f"\n{line}" for line in lines)


def retry_text(err: FunnelError) -> str:
    """The plain line for a busy server, a request that took too long, or the client's own timeout."""
    if err.still_reaching:
        return err.message
    seconds = err.reset_in if err.reset_in > 0 else DEFAULT_RETRY_AFTER_S
    wait = f"{seconds} second{'' if seconds == 1 else 's'}"
    if err.error == "server_busy":
        return f"The diagnostics server is busy. Try again in {wait}."
    return f"The diagnostics request took too long. Try again in {wait}."


def plain_cta(err: FunnelError, run: RunContext) -> str:
    """Render the CTA as plain text — no Rich markup, safe for machine consumers.

    Single source for `formatters/json.py::format_server_error`'s `message` field and
    `interfaces/mcp/tools.py::_attach_funnel`'s `funnel.message`, so a rate-limit /
    payload-cap / atom-cap rejection reads identically on both surfaces — neither carries
    `format_cta`'s terminal `[link=...][bold]...[/bold][/link]` tags. Disables emoji
    substitution (``emoji=False``) so a server ``message`` containing a `:name:`
    shortcode renders as the literal text, not a substituted emoji glyph, in JSON/MCP
    output.
    """

    return render_markup(format_cta(err, run, command_line=False), emoji=False).plain


def _short_url_label(url: str) -> str:
    """Return `netloc + path` from a URL, dropping query string and fragment.

    Used as the clickable label in OSC 8 hyperlinks so the user sees
    `github.com/reporails/cli/issues/new` instead of an 800-character
    percent-encoded prefilled form URL.
    """
    parts = urlsplit(url)
    return f"{parts.netloc}{parts.path}" if parts.netloc else url


def _with_url(text: str, url: str) -> str:
    if not url:
        return text
    label = _short_url_label(url)
    return f"{text} → [link={url}][bold]{label}[/bold][/link]"


# Errors whose local template is shown instead of the server's own message.
_LOCAL_TEMPLATE_ERRORS = frozenset({"file_budget_exceeded"})


_CTA_TEMPLATES: dict[tuple[str, str], str] = {
    (
        "rate_limit_exceeded",
        "anonymous",
    ): (
        "Anonymous limit hit ({err.limit}/hr). {err.reset_phrase}"
        "Sign in with `ails login` to raise it to 100/hr, then upgrade to Pro for 1,200/hr"
    ),
    ("rate_limit_exceeded", "free"): (
        "Hit the free limit ({err.limit}/hr). {err.reset_phrase}Upgrade to Pro to raise it to 1,200/hr"
    ),
    ("rate_limit_exceeded", "pro"): (
        "Hit your hourly limit ({err.limit}/hr). {err.reset_phrase}File an issue with your use case so we can raise it"
    ),
    ("payload_too_large", "anonymous"): (
        "Project too large for anonymous (2 MB cap). "
        "Sign in with `ails login` to raise it to 5 MB, then upgrade to Pro for 20 MB"
    ),
    ("payload_too_large", "free"): (
        "Project too large on the free tier (5 MB cap). Upgrade to Pro to raise it to 20 MB"
    ),
    ("payload_too_large", "pro"): "Project exceeds the per-request payload cap — let us know your use case",
    ("atom_cap_exceeded", "anonymous"): (
        "Project too dense ({err.size:,} atoms, {err.limit:,} cap). The cap is the same on every plan."
    ),
    ("atom_cap_exceeded", "free"): (
        "Project too dense ({err.size:,} atoms, {err.limit:,} cap). The cap is the same on every plan."
    ),
    ("atom_cap_exceeded", "pro"): "Project exceeds {err.limit:,}-atom cap ({err.size:,} atoms).",
    ("file_budget_exceeded", "anonymous"): (
        "This run would pass the hourly budget of {err.limit:,} files ({err.files:,} files this hour, "
        "counting this run). {err.reset_phrase}A paid plan has no hourly file budget: sign in with `ails login`"
    ),
    ("file_budget_exceeded", "*"): (
        "This run would pass the hourly budget of {err.limit:,} files ({err.files:,} files this hour, "
        "counting this run). {err.reset_phrase}A paid plan has no hourly file budget"
    ),
    ("project_limit_reached", "*"): "Project limit reached — file an issue with your use case so we can raise it",
    ("file_cap_exceeded", "*"): (
        "Project has {err.files:,} files, over the {err.limit:,}-file cap — the same cap on every plan"
    ),
    ("scoring_limit_exceeded", "*"): (
        "Too large to score in one request: either the project as a whole, or one file that holds too "
        "many instructions. Leave folders out with `--exclude-dirs <folder>`, or list them under "
        "`exclude_dirs:` in `.ails/config.yml`; excluded folders are not checked. "
        "Or split the largest file into smaller ones. Or file an issue with your use case"
    ),
    ("preflight_oversized", "*"): "Payload exceeds local cap before transmission",
}
