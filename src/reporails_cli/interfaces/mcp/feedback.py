"""`validate(path=<file>)`'s `feedback` block: the file's own remaining findings after a
rewrite, cross-checked against the stored whole-project `validate`'s own workflow.
"""

from __future__ import annotations

from pathlib import Path

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonObject, JsonValue, as_list, as_object
from reporails_cli.core.platform.dto.diagnostics import walk_findings
from reporails_cli.core.platform.rules.rules_query import rule_title
from reporails_cli.core.platform.runtime.merger import normalize_finding_path
from reporails_cli.interfaces.mcp.remedy_brief import _sorted_findings

# An agent iterating a single file wants its remaining findings, not the whole file
# re-enumerated; 15 keeps the reply small while still naming every finding a realistic
# single-file rewrite pass would want to see in one look.
_FEEDBACK_LIMIT = 15


def _project_workflow_rule_files(stored: JsonObject | None) -> set[tuple[str, str]] | None:
    """Every `(rule, file)` pair anywhere in the STORED whole-project `validate` reply's own
    workflow (`stored`), keyed the same way the original project-wide `validate(path=<project>)`
    call stored it. `None` when no whole-project run is on record, so a caller with nothing to
    cross-check against leaves its candidates unfiltered.

    A `validate(path=<file>)` re-run scopes discovery to one file in isolation, which can
    surface a whole-file content-expectation finding (missing headings, missing an explicit
    prohibition) the file never draws in real project context — carried `impact_tier:
    gate_mover` with an unfilled empty `message`. The project's own stored workflow is ground
    truth for what actually counts; a `(rule, file)` pair absent from it names that artifact."""
    if not stored:
        return None
    workflow = stored.get("workflow")
    if not isinstance(workflow, dict):
        return None
    pairs: set[tuple[str, str]] = set()
    for loc in as_list(workflow.get("locations")):
        if not isinstance(loc, dict):
            continue
        for f in walk_findings(_finding_objects(loc.get("findings"))):
            if isinstance(f, dict):
                pairs.add((str(f.get("rule") or ""), str(f.get("file") or "")))
    return pairs


def _finding_objects(value: JsonValue) -> list[JsonObject]:
    """The finding objects a reply's `findings` field holds."""
    return [f for f in as_list(value) if isinstance(f, dict)]


def _rules_fired_before(stored: JsonObject | None, rel: str) -> set[str] | None:
    """Every rule that fired on the file `rel` in the STORED whole-project `validate` reply
    (`stored`), whether in its workflow or in its plain per-file findings. `None` when no
    whole-project reply is on record."""
    if not stored:
        return None
    workflow_raw, per_file_raw = _raw_file_findings(stored, rel)
    return {str(f.get("rule") or "") for f in workflow_raw + per_file_raw}


def _shaped(run: RunContext, f: JsonObject) -> JsonObject:
    """One finding as a `feedback` entry: a workflow finding carries its `op`, a plain per-file
    finding its `fix` and no `impact_tier`. A finding with no message reads as its rule's title."""
    entry: JsonObject = {
        "rule": f.get("rule", ""),
        "line": f.get("line"),
        "message": f.get("message") or rule_title(run, str(f.get("rule") or "")),
        "impact_tier": f.get("impact_tier", ""),
    }
    if f.get("op"):
        entry["op"] = f["op"]
    if f.get("fix"):
        entry["fix"] = f["fix"]
    return entry


def _raw_file_findings(payload: JsonObject, rel: str) -> tuple[list[JsonObject], list[JsonObject]]:
    """`(workflow findings, plain per-file findings)` of the file `rel` in `payload`."""
    file_entry = as_object(as_object(payload.get("files")).get(rel))
    per_file = _finding_objects(file_entry.get("findings"))
    workflow = as_object(payload.get("workflow"))
    from_workflow: list[JsonObject] = []
    for loc in as_list(workflow.get("locations")):
        if isinstance(loc, dict):
            from_workflow.extend(
                f
                for f in walk_findings(_finding_objects(loc.get("findings")))
                if isinstance(f, dict) and f.get("file") == rel
            )
    return from_workflow, per_file


def _new_kind_findings(
    run: RunContext, workflow_raw: list[JsonObject], per_file_raw: list[JsonObject], fired_before: set[str]
) -> list[JsonObject]:
    """The findings whose rule fired nowhere on the file in the stored whole-project reply
    (`fired_before`), error severity first, then by `impact_tier`. A finding with no message that is not an error
    is a single-file-scope artifact and is left out; an error is never left out."""
    error_rules = {str(f.get("rule") or "") for f in per_file_raw if f.get("severity") == "error"}
    found: list[JsonObject] = []
    seen: set[tuple[str, JsonValue, str]] = set()
    for raw in workflow_raw + per_file_raw:
        c = _shaped(run, raw)
        key = (str(c["rule"]), c["line"], str(c["message"]))
        # "No message" is read from the raw finding: `_shaped` fills it with the rule's title.
        if (
            str(c["rule"]) in fired_before
            or key in seen
            or (not raw.get("message") and str(c["rule"]) not in error_rules)
        ):
            continue
        seen.add(key)
        found.append(c)
    return sorted(_sorted_findings(found), key=lambda c: str(c["rule"]) not in error_rules)


def file_feedback(
    run: RunContext, payload: JsonObject, target: Path, scan_root: Path, stored: JsonObject | None
) -> list[JsonObject]:
    """The `feedback` list for `validate(path=<file>)` on a snapshotted file: `target`'s own
    remaining findings from THIS single-file run, weakest-first (`impact_tier`: gate_mover ->
    conditional -> cosmetic -> ""), at most `_FEEDBACK_LIMIT`.

    Prefers the paid `workflow`'s own findings for `target` (already shaped `{rule, file, line,
    pi, op, expect, impact_tier}` — `pi`/`file` dropped, the rest carried through) when any
    location names one; falls back to `target`'s plain per-file findings (`fix` as given,
    `impact_tier` `""`) when the workflow is absent or none of its findings land on this file.
    Either way, a candidate whose `(rule, file)` pair is absent from the STORED whole-project
    workflow (`_project_workflow_rule_files`) is dropped — a single-file-scope artifact the
    project diagnosis never counts — unless no whole-project run is on record to cross-check
    against, in which case nothing is dropped.

    A finding is a new kind only when its rule fired nowhere on this file in that stored reply
    (neither in its workflow nor in its per-file findings); such a finding is one the rewrite
    itself introduced: it is kept (when it has a message, or is an error) and listed
    ahead of the rest, error severity first, so the cap never pushes it out. Empty when the
    run found nothing either way.

    `stored` is the whole-project `validate` reply stored for `scan_root` (`None` when there is none);
    A path under the user home is written relative to it.
    """
    rel = normalize_finding_path(str(target), scan_root, home=run.home().user_home)
    known_pairs = _project_workflow_rule_files(stored)

    def _counted(rule: JsonValue) -> bool:
        return known_pairs is None or (str(rule or ""), rel) in known_pairs

    workflow_raw, per_file_raw = _raw_file_findings(payload, rel)
    workflow_findings = [_shaped(run, f) for f in workflow_raw if _counted(f.get("rule"))]
    per_file = [_shaped(run, f) for f in per_file_raw if _counted(f.get("rule"))]
    kept = _sorted_findings(workflow_findings or per_file)
    fired_before = _rules_fired_before(stored, rel)
    if fired_before is None:
        return kept[:_FEEDBACK_LIMIT]
    new_kind = _new_kind_findings(run, workflow_raw, per_file_raw, fired_before)
    kept = [f for f in kept if str(f["rule"]) not in {str(n["rule"]) for n in new_kind}]
    return (new_kind + kept)[:_FEEDBACK_LIMIT]
