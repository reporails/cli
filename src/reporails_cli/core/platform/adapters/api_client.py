"""Client for the reporails diagnostics server.

Sends a text-stripped RulesetMap and deserializes the response into the shared
`dto.diagnostics` shapes. AILS_SERVER_URL overrides the default server.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from dataclasses import replace

import httpx

from reporails_cli.core.platform.adapters.notices_wire import NOTICES_HEADER, notices_from_header
from reporails_cli.core.platform.adapters.payload import encode_msgpack, mapped_paths, project_local, project_payload
from reporails_cli.core.platform.adapters.rate_cooldown import active_cooldown, record_cooldown
from reporails_cli.core.platform.adapters.workflow_wire import deserialize_workflow
from reporails_cli.core.platform.config.api_key import api_key_for
from reporails_cli.core.platform.config.bootstrap import env_flag, offline_requested
from reporails_cli.core.platform.config.credentials import (
    refresh_stored_tier,
    signed_in_recently,
)
from reporails_cli.core.platform.config.endpoints import server_url
from reporails_cli.core.platform.contract.errors import CredentialNotSentError
from reporails_cli.core.platform.contract.json_value import (
    JsonObject,
    JsonValue,
    as_int,
    as_object,
    as_str,
    opt_float,
    opt_int,
)
from reporails_cli.core.platform.dto.diagnostics import (
    CREDENTIAL_NOT_SENT,
    DEFAULT_RETRY_AFTER_S,
    OFFLINE_REQUESTED,
    STILL_REACHING_MESSAGE,
    CrossFileCoordinate,
    CrossFileFinding,
    Diagnostic,
    FileAnalysis,
    FindingSeverity,
    FunnelError,
    Hint,
    LintResponse,
    LintResult,
    LocalTier,
    Notice,
    QualityResult,
    RulesetReport,
    is_finding_severity,
)
from reporails_cli.core.platform.dto.models import LocalEntry
from reporails_cli.core.platform.dto.ruleset import RulesetMap
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.core.platform.dto.sign_in import Credential, Surface
from reporails_cli.core.platform.policy.preflight import parse_error_body, preflight_oversized, reply_tier
from reporails_cli.core.platform.utils.version import installed_version

logger = logging.getLogger(__name__)

_REQUEST_TIMEOUT_S = 30.0

# The server path a diagnose request is posted to.
DIAGNOSE_PATH = "/v1/diagnose"
# The diagnose path on a dev server (`AILS_DEV_MODE`).
DEV_DIAGNOSE_PATH = "/diagnose"
# The server path a handshake request is sent to.
HANDSHAKE_PATH = "/v1/handshake"


def _reply_notices(response: httpx.Response) -> tuple[Notice, ...]:
    """The notices a reply carries in its notices header; none when it has no headers or no header."""
    headers = getattr(response, "headers", None) or {}
    return notices_from_header(headers.get(NOTICES_HEADER))


def offline_reply() -> LintResponse | None:
    """The reply standing in for the server when local checks only were asked for (no request is made); else None."""
    if not offline_requested():
        return None
    return LintResponse(
        funnel_error=FunnelError(
            error=OFFLINE_REQUESTED,
            message="Server analysis did not run (--offline): local checks only.",
        )
    )


def _user_agent() -> str:
    """Return `reporails-cli/<version>` for outgoing diagnostic requests.

    Sends a distinct UA instead of the default `python-httpx/*` one.
    """
    return f"reporails-cli/{installed_version()}"


# ──────────────────────────────────────────────────────────────────
# CLIENT
# ──────────────────────────────────────────────────────────────────


class AilsClient:
    """Diagnostics client — HTTP to the diagnostics server, local fallback.

    Sends a text-stripped RulesetMap to the server. AILS_SERVER_URL overrides
    the default server. Returns None when the server is unreachable.
    """

    def __init__(self, tier: str, credential: Credential | None) -> None:
        self.base_url = server_url()
        self.credential = credential
        self.api_key = credential.key if credential else ""
        self.tier = tier

    def lint(
        self,
        ruleset_map: RulesetMap,
        local: Sequence[LocalEntry] = (),
        structural_required: int = 0,
        *,
        anchors: PathAnchors,
    ) -> LintResponse:
        """Run diagnostics on a ruleset map via the API.

        The root of `anchors` is the checked project's own root — the same root the rest of the run
        resolves local paths against — and every
        wire `path` / `local_files` entry rides relative to it, never the terminal's working
        directory. The caller always has it; there is no default.
        A path under the home folder of `anchors` is written `~/`-relative on the wire.
        `local` holds one entry per reported local finding, and `structural_required`
        is the count of structural rule classes the project is subject to.
        Returns LintResponse — `.result` on 2xx, `.funnel_error` on a tier-aware 4xx or
        local preflight rejection, both None on network failure. When local checks only were
        asked for, no request is made and `.funnel_error` is `offline_requested`.
        """
        return offline_reply() or self._lint_remote(ruleset_map, local, structural_required, anchors=anchors)

    def _lint_remote(
        self,
        ruleset_map: RulesetMap,
        local: Sequence[LocalEntry],
        structural_required: int,
        *,
        anchors: PathAnchors,
    ) -> LintResponse:
        """POST the projected RulesetMap to the diagnostic backend."""
        payload = project_payload(ruleset_map, anchors)
        if local:
            payload.update(project_local(local, mapped_paths(payload), anchors))
        if structural_required:
            payload["structural_required"] = structural_required
        if not payload.get("files"):
            logger.warning("No instruction files in payload — skipping remote diagnostics")
            return LintResponse()
        cap_error = preflight_oversized(payload, has_api_key=bool(self.api_key))
        if cap_error is not None:
            logger.warning("Preflight rejected payload: %s (%d/%d)", cap_error.error, cap_error.size, cap_error.limit)
            return LintResponse(funnel_error=cap_error)
        cooldown = active_cooldown(self.base_url, self.api_key)
        if cooldown is not None:
            logger.debug("Rate limit still in effect for %ds — skipping remote diagnostics", cooldown.reset_in)
            return LintResponse(funnel_error=cooldown)
        body = encode_msgpack(payload)
        return self._post_payload(body)

    def _status_error(self, response: httpx.Response) -> FunnelError:
        """The funnel error for a non-2xx reply: a busy or slow server, a tier-aware 4xx, or a plain HTTP error."""
        status = response.status_code
        retry_after = getattr(response, "headers", {}).get("Retry-After")
        funnel_err = parse_error_body(status, response.text, retry_after)
        if funnel_err is not None:
            self._remember_tier(funnel_err.tier)
            logger.log(
                logging.WARNING if funnel_err.retryable else logging.DEBUG,
                "Server returned %d %s for tier=%s",
                status,
                funnel_err.error,
                funnel_err.tier,
            )
            record_cooldown(self.base_url, self.api_key, funnel_err)
            return self.early_rejection(funnel_err)
        logger.warning("Remote diagnostic returned HTTP %d (no parseable body)", status)
        return FunnelError(error="http_error", status=status, message=f"Diagnostics server returned HTTP {status}")

    def early_rejection(self, err: FunnelError) -> FunnelError:
        """`err`, with a "still reaching the server" message when a key rejected right after sign-in is the cause.

        Applies only to `invalid_api_key`: a malformed header is not a delay in the key arriving.
        """
        if err.error != "invalid_api_key" or not self.api_key:
            return err
        if not signed_in_recently(self.api_key):
            return err
        return replace(err, message=STILL_REACHING_MESSAGE)

    def _sent_stored_key(self) -> bool:
        """True only for a request that carried the key as its Authorization header."""
        return bool(self.api_key) and not env_flag("AILS_DEV_MODE")

    def _remember_tier(self, tier: str) -> None:
        """Keep the stored tier in step with the tier a server reply named (stored key only)."""
        if self._sent_stored_key():
            refresh_stored_tier(self.api_key, tier)

    def diagnose_request(self, content_type: str, surface: Surface | None = None) -> tuple[str, dict[str, str]]:
        """The diagnose URL and request headers for this client, for a body of `content_type`.

        With a `surface`, the URL is the handshake's and the headers also name that surface.
        Dev mode sends no key. Raises `CredentialNotSentError` when the credential may not go to the server.
        """
        base = self.base_url
        ua = _user_agent()
        if env_flag("AILS_DEV_MODE"):
            return f"{base}{DEV_DIAGNOSE_PATH}", {"X-Tier": self.tier, "Content-Type": content_type, "User-Agent": ua}
        headers = {"Content-Type": content_type, "User-Agent": ua}
        key = api_key_for(base, self.credential)
        if key:
            headers["Authorization"] = f"Bearer {key}"
        if surface is None:
            return f"{base}{DIAGNOSE_PATH}", headers
        return f"{base}{HANDSHAKE_PATH}", {**headers, "X-Reporails-Surface": surface}

    def _post_payload(self, body: bytes) -> LintResponse:
        """Execute the HTTP round-trip; isolated so _lint_remote stays within return-count budget."""
        try:
            url, headers = self.diagnose_request("application/msgpack")
        except CredentialNotSentError as exc:
            return LintResponse(funnel_error=FunnelError(error=CREDENTIAL_NOT_SENT, message=str(exc)))
        reply: JsonValue = None
        status = 0
        try:
            resp = httpx.post(url, content=body, headers=headers, timeout=_REQUEST_TIMEOUT_S)
            status = resp.status_code
            resp.raise_for_status()
            reply = resp.json()
            result = _deserialize_lint_result(reply)
            self._remember_tier(result.tier)
            return LintResponse(result=result, notices=_reply_notices(resp))
        except httpx.TimeoutException:
            logger.warning("Remote diagnostic request timed out after %.1fs", _REQUEST_TIMEOUT_S)
            return LintResponse(funnel_error=FunnelError(error="timeout", reset_in=DEFAULT_RETRY_AFTER_S))
        except httpx.HTTPStatusError as exc:
            return LintResponse(funnel_error=self._status_error(exc.response), notices=_reply_notices(exc.response))
        except httpx.HTTPError as exc:
            logger.warning("Remote diagnostic network error: %s", exc)
            return LintResponse(
                funnel_error=FunnelError(
                    error="network_error",
                    message="Could not reach the diagnostics server",
                )
            )
        except (json.JSONDecodeError, KeyError, ValueError, TypeError) as exc:
            logger.warning("Remote diagnostic response malformed: %s", exc)
            tier = reply_tier(reply)
            self._remember_tier(tier)
            return LintResponse(
                funnel_error=FunnelError(
                    error="malformed_response",
                    message="Diagnostics server returned an unreadable response",
                    tier=tier,
                    status=status,
                )
            )


def _severity(value: object, owner: str) -> FindingSeverity:
    """`value` when it is a known severity; otherwise `info`, with a warning naming the value and `owner`."""
    if is_finding_severity(value):
        return value
    logger.warning("Finding %r has unknown severity %r; showing it as info", owner, value)
    return "info"


def _section(data: JsonObject, key: str) -> list[JsonValue]:
    """The list under `key` in a reply object; empty when absent, `ValueError` when it is not a list."""
    raw = data.get(key, [])
    if not isinstance(raw, list):
        raise ValueError(f"response `{key}` is {type(raw).__name__}, not a list")
    return raw


def _diagnostic(d: JsonObject, fa_file: str) -> Diagnostic | None:
    """One `diagnostics[]` row of a file; None (with a warning) when a required field is missing or mistyped."""
    d_line, d_severity, d_rule = opt_int(d.get("line")), d.get("severity"), d.get("rule")
    if d_line is None or d_severity is None or not isinstance(d_rule, str):
        logger.warning("Skipping diagnostic with missing required field in file %s: %s", fa_file, d)
        return None
    d_file = d.get("file", fa_file)
    return Diagnostic(
        file=d_file if isinstance(d_file, str) else fa_file,
        line=d_line,
        severity=_severity(d_severity, d_rule),
        rule=d_rule,
        message=as_str(d.get("message")),
        fix=as_str(d.get("fix")),
        impact_tier=as_str(d.get("impact_tier", "")),
        pi=opt_int(d.get("pi")),
        partner_line=opt_int(d.get("partner_line")),
        partner_file=as_str(d.get("partner_file")) or None,
        overlap_pct=opt_int(d.get("overlap_pct")),
    )


def _deserialize_per_file(report_data: JsonObject) -> tuple[FileAnalysis, ...]:
    """Deserialize the per_file section of the API response."""
    items: list[FileAnalysis] = []
    for fa in _section(report_data, "per_file"):
        if not isinstance(fa, dict):
            logger.warning("Skipping per_file entry that is not an object: %s", fa)
            continue
        fa_file = fa.get("file")
        if not isinstance(fa_file, str):
            logger.warning("Skipping per_file entry with missing 'file' key")
            continue
        diagnostics: list[Diagnostic] = []
        for d in _section(fa, "diagnostics"):
            if not isinstance(d, dict):
                logger.warning("Skipping diagnostic that is not an object in file %s: %s", fa_file, d)
                continue
            diagnostic = _diagnostic(d, fa_file)
            if diagnostic is not None:
                diagnostics.append(diagnostic)
        items.append(
            FileAnalysis(
                file=fa_file,
                diagnostics=tuple(diagnostics),
                stats=as_object(fa.get("stats", {})),
                display_score=opt_float(fa.get("display_score")),
            )
        )
    return tuple(items)


def _cross_file_row(cf: JsonObject) -> CrossFileFinding | None:
    """One `cross_file[]` row; None (with a warning) when a required field is missing or mistyped."""
    file_1, file_2, finding_type = cf.get("file_1"), cf.get("file_2"), cf.get("finding_type")
    line_1, line_2 = opt_int(cf.get("line_1")), opt_int(cf.get("line_2"))
    if not (
        isinstance(file_1, str)
        and isinstance(file_2, str)
        and isinstance(finding_type, str)
        and line_1 is not None
        and line_2 is not None
    ):
        logger.warning("Skipping cross_file entry with missing required field: %s", cf)
        return None
    return CrossFileFinding(file_1=file_1, file_2=file_2, line_1=line_1, line_2=line_2, finding_type=finding_type)


def _deserialize_cross_file(report_data: JsonObject) -> tuple[CrossFileFinding, ...]:
    """Deserialize the cross_file section of the API response."""
    items: list[CrossFileFinding] = []
    for cf in _section(report_data, "cross_file"):
        row = _cross_file_row(cf) if isinstance(cf, dict) else None
        if row is None:
            if not isinstance(cf, dict):
                logger.warning("Skipping cross_file entry that is not an object: %s", cf)
            continue
        items.append(row)
    return tuple(items)


def _deserialize_local_tiers(report_data: JsonObject) -> tuple[LocalTier, ...]:
    """Deserialize the local_tiers section of the report; a malformed row is skipped."""
    raw = report_data.get("local_tiers")
    rows: list[LocalTier] = []
    for row in raw if isinstance(raw, list) else ():
        if not isinstance(row, dict):
            logger.warning("Skipping local_tiers entry that is not an object: %s", row)
            continue
        file, rule, line, tier = (row.get(k) for k in ("file", "rule", "line", "impact_tier"))
        if not (isinstance(file, str) and isinstance(rule, str) and isinstance(tier, str) and tier):
            logger.warning("Skipping local_tiers entry with missing field: %s", row)
            continue
        if not isinstance(line, int) or isinstance(line, bool):
            logger.warning("Skipping local_tiers entry with a non-integer line: %s", row)
            continue
        rows.append(LocalTier(file=file, rule=rule, line=line, impact_tier=tier))
    return tuple(rows)


def _deserialize_quality(report_data: JsonObject) -> QualityResult | None:
    """Deserialize the quality section of the API response; None when the reply carries none."""
    q_data = report_data.get("quality")
    if not isinstance(q_data, dict):
        return None
    return QualityResult(display_score=opt_float(q_data.get("display_score")))


def _hint(h: JsonObject) -> Hint | None:
    """One `hints[]` row; None (with a warning) when a required field is missing or mistyped."""
    h_file, h_type, h_count = h.get("file"), h.get("diagnostic_type"), opt_int(h.get("count"))
    if not (isinstance(h_file, str) and isinstance(h_type, str) and h_count is not None):
        logger.warning("Skipping hint entry with missing required field: %s", h)
        return None
    return Hint(
        file=h_file,
        diagnostic_type=h_type,
        count=h_count,
        severity=_severity(h.get("severity", "warning"), f"{h_type} hint"),
        error_count=as_int(h.get("error_count", 0), 0),
        warning_count=as_int(h.get("warning_count", 0), 0),
    )


def _deserialize_hints(data: JsonObject) -> tuple[Hint, ...]:
    """Deserialize the hints section of the API response."""
    items: list[Hint] = []
    for h in _section(data, "hints"):
        if not isinstance(h, dict):
            logger.warning("Skipping hint entry that is not an object: %s", h)
            continue
        hint = _hint(h)
        if hint is not None:
            items.append(hint)
    return tuple(items)


def _deserialize_cross_file_coordinates(data: JsonObject) -> tuple[CrossFileCoordinate, ...]:
    """Deserialize the cross_file_coordinates section of the API response."""
    items: list[CrossFileCoordinate] = []
    for c in _section(data, "cross_file_coordinates"):
        if not isinstance(c, dict):
            logger.warning("Skipping cross_file_coordinate that is not an object: %s", c)
            continue
        f1, f2, ft, cnt = c.get("file_1"), c.get("file_2"), c.get("finding_type"), opt_int(c.get("count"))
        if not (isinstance(f1, str) and isinstance(f2, str) and isinstance(ft, str) and cnt is not None):
            logger.warning("Skipping cross_file_coordinate with missing field: %s", c)
            continue
        items.append(CrossFileCoordinate(file_1=f1, file_2=f2, finding_type=ft, count=cnt))
    return tuple(items)


def _deserialize_lint_result(data: JsonValue) -> LintResult:
    """Deserialize API JSON response to LintResult.

    A body that is not an object, or that has no `report` object, is a malformed response (`ValueError`).
    """
    if not isinstance(data, dict):
        raise ValueError(f"response body is {type(data).__name__}, not an object")
    report_data = data.get("report")
    if not isinstance(report_data, dict):
        raise ValueError(f"response `report` is {type(report_data).__name__}, not an object")

    report = RulesetReport(
        per_file=_deserialize_per_file(report_data),
        local_tiers=_deserialize_local_tiers(report_data),
        cross_file=_deserialize_cross_file(report_data),
        quality=_deserialize_quality(report_data),
    )

    return LintResult(
        report=report,
        hints=_deserialize_hints(data),
        cross_file_coordinates=_deserialize_cross_file_coordinates(data),
        # A response that names no tier stays EMPTY, never "free".
        tier=reply_tier(data),
        workflow=deserialize_workflow(data),
    )
