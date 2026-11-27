"""The reply of `remedy_brief` for a path whose workflow the last `validate` stored."""

from pathlib import Path

from reporails_cli.core.mapper.models import Models
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonObject, as_list, as_str
from reporails_cli.interfaces.mcp.remedy_brief import build_remedy_brief
from reporails_cli.interfaces.mcp.validate_state import state_key, validate_states
from reporails_cli.interfaces.mcp.validate_targets import target_tokens


def _unbriefable(no_location: bool, location: int, count: int) -> JsonObject:
    """The error reply for a stored workflow a brief cannot be built from: no such location, or no
    preservation contract (a brief without it holds the rewrite to no rules)."""
    if no_location:
        return {
            "error": "location_not_found",
            "message": f"The workflow has no location {location}; it has {count}.",
        }
    return {
        "error": "contract_missing",
        "message": (
            "This path's last validate carried no preservation contract, so a brief would hold the rewrite "
            "to no rules. Call validate again; if it stays missing, the server reply lacks it."
        ),
    }


def stored_workflow_brief(
    run: RunContext,
    path: str,
    location: int,
    targets: list[str] | None,
    has_guide: bool,
    project_root: Path,
    *,
    models: Models,
) -> JsonObject:
    """`remedy_brief(path, location, targets, has_guide)`'s body: a caller without the rewrite
    guide (`has_guide` false) is refused with `plugin_update_required` before anything else. Reads
    the last `validate(path, targets)`'s stored workflow and scan root and builds the location's
    rewrite brief, never running `validate`'s pipeline. A served brief resets the path's
    `call_count` so a multi-round pass survives past `MAX_CALLS`; `consecutive_unchanged` is untouched.

    An unpaid or offline caller's `validate` never carries a `workflow` key at all (a
    DIFFERENT cause from never having called `validate`): `workflow_requires_pro` names that
    real cause, never "call validate first" — which would send the agent straight back into
    `validate`'s own circuit breaker, with no way to learn the brief is what it actually lacks.
    """
    if not has_guide:
        return {
            "error": "plugin_update_required",
            "message": (
                "This version of reporails needs the reporails plugin 0.6.2 or later. "
                "Update the plugin, then run heal again."
            ),
        }
    state = validate_states.get(state_key(path, project_root, target_tokens(targets)))
    if state is None or not state.full_payload:
        return {
            "error": "no_workflow",
            "message": "Call validate for this path (and these targets) first; remedy_brief reads its workflow.",
        }
    if "workflow" not in state.full_payload:
        return {
            "error": "workflow_requires_pro",
            "message": (
                "The rewrite brief is a Pro feature. This path's last validate carried no rewrite "
                "workflow to brief from — calling validate again will not produce one."
            ),
        }
    workflow = state.full_payload.get("workflow")
    if not isinstance(workflow, dict):
        return {
            "error": "no_workflow",
            "message": "Call validate for this path (and these targets) first; remedy_brief reads its workflow.",
        }
    locations = as_list(workflow.get("locations"))
    loc = next((entry for entry in locations if isinstance(entry, dict) and entry.get("order") == location), None)
    contract = as_str(workflow.get("preservation_contract"))
    if loc is None or not contract:
        return _unbriefable(loc is None, location, len(locations))
    scan_root = state.scan_root or Path(path).resolve()
    reply = build_remedy_brief(
        run, loc, scan_root, state.last_ruleset_map, preservation_contract=contract, models=models
    )
    if "error" not in reply:
        state.call_count = 0
    return reply
