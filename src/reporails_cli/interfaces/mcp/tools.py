"""MCP `validate` tool translation: a core check run into the reply payload.

`core/pipeline/check_one.py` decides what is checked and returns a typed `CheckRun` or a `Refusal`; this
module words the refusal as a structured reply and formats the run as the payload (findings, stats, surface
health and, on the paid plan, the remediation workflow). `preflight` and `explain` live in `rule_tools.py`.
"""

import time
from collections.abc import Callable
from functools import partial
from pathlib import Path

from reporails_cli.core.discovery.agents import get_known_agents
from reporails_cli.core.discovery.exclusions import no_exclusions
from reporails_cli.core.mapper.models import Models
from reporails_cli.core.pipeline.check_one import (
    check_path,
    model_refusal,
    resolve_scan_target,
)
from reporails_cli.core.pipeline.named_targets import shown_paths, unchecked_paths
from reporails_cli.core.pipeline.server_gate import server_gate
from reporails_cli.core.platform.adapters.daemon_socket import UnixDaemonSocket
from reporails_cli.core.platform.adapters.http_get import http_get
from reporails_cli.core.platform.adapters.key_check import handshake
from reporails_cli.core.platform.adapters.server_lint import ServerLint
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonObject
from reporails_cli.core.platform.dto.diagnostics import FunnelError, tiers_unpaid
from reporails_cli.core.platform.dto.pipeline import NO_NAMED_PATHS, CheckRun, NamedPaths, Refusal
from reporails_cli.core.platform.dto.platform import CombinedResult
from reporails_cli.core.platform.dto.ruleset import RulesetMap
from reporails_cli.core.platform.dto.targets import TargetReport, UnevaluatedTarget
from reporails_cli.formatters import json as json_formatter
from reporails_cli.formatters import mcp as mcp_formatter
from reporails_cli.formatters.host_hooks import host_hooks_field
from reporails_cli.formatters.text.funnel_cta import plain_cta

_MODEL_DOWNLOADING = "The reporails model (~275 MB) is downloading for first use. Call validate again shortly."


def _unknown_agent_error(agent: str, run: RunContext) -> JsonObject:
    """The structured MCP equivalent of the CLI's `_validate_agent` exit.

    `ails --agent <bad>` (or a project's misconfigured `default_agent`) prints
    "Unknown agent: <bad>" + "Known agents: ..." and exits before ever discovering files.
    MCP has no console to print to, so it surfaces the same two facts as fields instead of
    masking the misconfiguration behind a generic "No instruction files found".
    """

    return {"error": f"Unknown agent: {agent}", "known_agents": [*sorted(get_known_agents(run))]}


def _rules_missing_payload(message: str) -> JsonObject:
    """The reply when the rules folder is missing or has no `core` rules; `message` says why."""

    return {"needs_install": True, "message": message}


def refusal_payload(refusal: Refusal, run: RunContext) -> JsonObject:
    """The structured reply for a path that was not checked."""
    match refusal.kind:
        case "rules_missing":
            return _rules_missing_payload(refusal.text)
        case "unknown_agent":
            return _unknown_agent_error(refusal.agent, run)
        case "empty_project":
            return json_formatter.empty_result_payload(
                run, refusal.target or Path.cwd(), refusal.excluded, TargetReport(refusal.unevaluated)
            )
        case "model_downloading":
            return {"error": refusal.kind, "message": _MODEL_DOWNLOADING}
        case "model_unavailable" | "server_refused" | "server_unreachable" | "credential_not_sent":
            return {"error": refusal.kind, "message": refusal.message}
        case "path_not_found" | "failed":
            return {"error": refusal.message}


def model_not_ready_error(run: RunContext) -> JsonObject | None:
    """The error payload when the model set is not ready (downloading it once first), else `None`."""
    refusal = model_refusal(run, http_get)
    return None if refusal is None else refusal_payload(refusal, run)


# Seconds a passed handshake is reused by this server process, so a repeat or a re-validate in a heal loop
# does not ask the service again.
HANDSHAKE_REUSE_S = 60.0

# When this process's last handshake passed (`time.monotonic`); a refusal is never stored.
_gate_passed: dict[str, float] = {}


def _server_refusal(run: RunContext) -> Refusal | None:
    """The refusal when the server will not serve this caller; a handshake that passed inside
    `HANDSHAKE_REUSE_S` is not asked again."""
    passed_at = _gate_passed.get("at")
    if passed_at is not None and time.monotonic() - passed_at < HANDSHAKE_REUSE_S:
        return None
    refusal = server_gate(
        run.environment(),
        "mcp",
        partial(handshake, tier=run.tier(), credential=run.credential(), fetch=http_get),
    )
    if refusal is None:
        _gate_passed["at"] = time.monotonic()
    else:
        _gate_passed.clear()
    return refusal


def unserved_or_model_not_ready_error(run: RunContext) -> JsonObject | None:
    """The error payload when the server will not serve this caller, else when the model set is not ready."""
    refusal = _server_refusal(run)
    return refusal_payload(refusal, run) if refusal is not None else model_not_ready_error(run)


def with_host_hooks(payload: JsonObject, result: CombinedResult, run: RunContext) -> JsonObject:
    """`payload` plus the `host_hooks` entries of `result`, for the MCP `validate` reply only:
    `ails check -f json` never lists the machine's own hooks."""
    configs = {hook.agent: run.rules().config(hook.agent) for hook in result.hooks}
    return {**payload, **host_hooks_field(result.hooks, configs)}


def is_retryable_reply(payload: JsonObject) -> bool:
    """True when the reply's server failure is a temporary one (`funnel.retryable`)."""
    funnel = payload.get("funnel")
    return isinstance(funnel, dict) and funnel.get("retryable") is True


def _attach_funnel(payload: JsonObject, funnel_error: FunnelError | None, run: RunContext) -> JsonObject:
    """Carry a server funnel rejection onto the payload as a top-level `funnel` object.

    Without this, a rate-limit / payload cap / atom cap / project-limit rejection was
    indistinguishable from an offline server: both left `offline: true` and no explanation. The CLI
    text path shows the same information via `_render_funnel_cta`
    (`formatters.text.funnel_cta::format_cta`); this mirrors it for MCP consumers.

    `payload["offline"]` is left exactly as `format_combined_result` already set it. A funnel
    rejection only ever reaches here when the server produced no diagnostics report — the same
    condition the CLI's own JSON `offline` field reports for the same run — so this never
    recomputes `offline` from the rejection's own HTTP status; a plain 404/500 with no
    parseable body carries a real status yet is still an offline run on both surfaces.

    `message` and the payload's `server_error` both build from the same `plain_cta` /
    `format_server_error` serializer `formatters/json.py::format_server_error` uses, so the
    MCP `funnel` object, the MCP `server_error` field, and the CLI JSON `server_error` field
    agree word for word instead of drifting under three renderings of one error.
    """

    if not isinstance(funnel_error, FunnelError):
        return payload
    server_error = json_formatter.format_server_error(funnel_error, run.has_api_key())
    payload = {**payload, "server_error": server_error}
    payload["funnel"] = {
        "error": funnel_error.error,
        "message": plain_cta(funnel_error, run.has_api_key()),
        "upgrade_url": funnel_error.upgrade_url,
        "status": funnel_error.status,
        "tier": funnel_error.tier,
        "retryable": server_error["retryable"] if server_error else False,
        "retry_after": server_error["retry_after"] if server_error else None,
    }
    return payload


def unpaid_signed_in_reply(payload: JsonObject, run: RunContext) -> bool:
    """True when a signed-in user's reply carries a non-paid tier (reported, or named by a funnel
    rejection). Anonymous replies and paid replies are False."""

    if not run.has_api_key():
        return False
    funnel = payload.get("funnel")
    tier = payload.get("tier")
    funnel_tier = funnel.get("tier") if isinstance(funnel, dict) else None
    return tiers_unpaid(tier if isinstance(tier, str) else None, funnel_tier if isinstance(funnel_tier, str) else None)


def format_run(
    run: RunContext, checked: CheckRun, *, full: bool, targets: TargetReport = json_formatter.NO_TARGET_REPORT
) -> JsonObject:
    """The `validate` payload of a finished check. Unless `full` is set it is bounded to a
    top-N-per-file envelope (aggregate stats + surface_health stay whole), so a large repo stays under
    the harness per-tool-result token cap. A server funnel rejection is carried as a top-level `funnel`
    object; a mapper failure as a top-level `mapper_error` string, so a caller (`remedy_brief`'s
    `brief_unavailable`) can name the real cause instead of a bare "produced no map".
    `targets` lists the named targets nothing was checked for, each with its reason."""
    payload = json_formatter.format_combined_result(
        run,
        checked.result,
        ruleset_map=checked.ruleset_map,
        project_root=checked.scope.scan_root,
        file_type_by_path=checked.scope.file_type_by_path,
        targets=targets,
    )
    payload = with_host_hooks(_attach_funnel(payload, checked.funnel_error, run), checked.result, run)
    if checked.mapper_error is not None:
        payload["mapper_error"] = checked.mapper_error
    return payload if full else mcp_formatter.bound_validate_payload(run, payload)


def _left_out_targets(
    run: RunContext, given: Path, project_root: Path, report: Callable[[list[Path]], TargetReport] | None
) -> tuple[UnevaluatedTarget, ...]:
    """The named targets a run that checked no file lists: a file `path` no agent loads, and each target of the
    call with its reason, as `ails check` lists them."""
    rows: list[UnevaluatedTarget] = []
    if given.is_file():
        rows += unchecked_paths(
            run,
            {given},
            (),
            exclusions=no_exclusions(project_root),
            project_root=project_root,
            scan_target=project_root,
        )
    if report is not None:
        rows += report([]).unevaluated
    return tuple(dict.fromkeys(rows))


def run_pipeline_for_path(
    path: str,
    full: bool = False,
    named: NamedPaths = NO_NAMED_PATHS,
    *,
    project_root: Path,
    run: RunContext,
    models: Models,
    report: Callable[[list[Path]], TargetReport] | None = None,
    keep_shown: Callable[[JsonObject, set[Path]], JsonObject] | None = None,
) -> tuple[JsonObject, RulesetMap | None, float | None]:
    """Check `path` (directory or file); returns `(payload, ruleset_map, file_score)`. `ruleset_map` and
    `file_score` are `None` on a structured error/needs-install payload — the caller checks `"error"` /
    `"needs_install"` in the payload. A file `path` narrows the validated set to that single file, unless
    `named` holds other files, when the project is checked and the reply keeps the named ones;
    `file_score` is that single file's own display score (`None` for a directory or an unscored file).
    `project_root` roots the check, `named` holds files the caller named for a directory `path` and the
    named files and folders the run covers alone, and `run` is this tool call's own. `report` reads the named
    targets from the files the check covered; a run that covered none still lists each of them with its reason.
    `keep_shown` narrows the reply to the files a targeted run shows: the `narrow` files and those the run
    reached by link (`shown_paths`; no `@`-imported list is passed, the link reach holds them).
    """
    given = Path(path)
    if given.is_file() and named.files - {given.resolve()}:
        # A file `path` with other named files: the check covers the project, so each one is checked.
        path = str(resolve_scan_target(run, given.resolve(), project_root)[0])
    checked = check_path(
        path,
        project_root,
        named,
        lint=ServerLint(run.tier(), run.credential()),
        run=run,
        fetch=http_get,
        daemon=UnixDaemonSocket(),
        models=models,
    )
    if isinstance(checked, Refusal):
        if checked.kind == "empty_project":
            checked = checked._replace(unevaluated=_left_out_targets(run, given, project_root, report))
        return refusal_payload(checked, run), None, None
    targets = report(checked.scope.instruction_files) if report is not None else TargetReport()
    payload = format_run(run, checked, full=full, targets=targets)
    if keep_shown is not None and "files" in payload:
        scope = checked.scope
        payload = keep_shown(payload, shown_paths(scope.scan_root, named.narrow, (), scope.file_type_by_path))
    return payload, checked.ruleset_map, checked.file_score
