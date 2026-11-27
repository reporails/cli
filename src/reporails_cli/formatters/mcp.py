"""MCP output shaping — bounds the `validate` payload, assembles `remedy_brief`, and
renders the `explain` text.

Three live surfaces: `bound_validate_payload` caps a `validate` JSON payload to a
top-N-per-file / workflow-first envelope so a large repo stays under the client's
per-tool-result token cap, `remedy_brief_payload` assembles the `remedy_brief` reply from
its already-shaped parts, and `format_rule` renders one rule as readable text for
`explain`. All three build from plain dicts; no domain model is imported here.
"""

from __future__ import annotations

from typing import NamedTuple

from reporails_cli.core.mapper.md_parser import file_lines
from reporails_cli.core.mapper.parse import parse_blocks
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonObject, JsonValue, as_list, as_object, as_str, str_list
from reporails_cli.core.platform.dto.diagnostics import walk_findings
from reporails_cli.core.platform.utils.utils import compact_json
from reporails_cli.formatters.listed_reasons import listed_reason_text
from reporails_cli.formatters.text.rule_meta import rule_label
from reporails_cli.formatters.triage import LeverageTier, resolve_row_leverage

# ---------------------------------------------------------------------------
# Envelope — bound the validate payload
# ---------------------------------------------------------------------------

# Envelope defaults for the `validate` response. The full per-file finding set on a
# large repo blew a single-line JSON result past the harness per-tool-result token cap;
# the bounded default keeps the aggregate signal (stats + surface_health + level) whole
# and caps the enumerated findings, with a `full=true` opt-in for the complete set.
#
# A reply that carries a `workflow` zeroes these out below (the location
# index is the surface, not this raw top-N view). A reply without a `workflow` has no
# location index, so these defaults are the whole size bar for it on a large project.
_ENVELOPE_PER_FILE_LIMIT = 2
_ENVELOPE_MAX_FILES = 25
# The `cross_file` / `cross_file_coordinates` rows are enumeration too: one row per shared or
# repeated instruction, so a surface with many overlapping pairs grows them past everything
# else in the reply. They get the finding treatment — a top slice without a workflow, withheld
# behind `full=true` beside one — while `stats` keeps the pair counts. Unpaid tiers get
# `cross_file_coordinates` (file-pair + count, no line numbers) instead of `cross_file`; the two
# never both appear on one reply, but both are bounded the same way.
_ENVELOPE_CROSS_FILE_LIMIT = 8
_ENVELOPE_CROSS_FILE_COORD_LIMIT = 8

# What a `validate` reply's location index carries per location — no findings/relations (those
# come with `remedy_brief(path, location)`), just enough to route the next call.
LOCATION_INDEX_KEYS = ("order", "element", "kind", "loading", "files", "importance")

# A targeted workflow carries each kept location's findings/relations in the reply only while
# the whole reply, without its `rules` map, stays within this many characters — a broad target
# (e.g. every `skills` location in a project with dozens of skills) would otherwise re-grow the
# reply the index exists to bound. Past it the reply is index-only.
_TARGETED_REPLY_MAX_CHARS = 16_000
_TARGETED_DETAIL_KEYS = ("findings", "relations")
_TARGETED_INDEX_HINT = (
    "Targeted view over the reply size bar: the locations are indexed without their findings and "
    "relations. Call remedy_brief(path, location, targets) for a location's findings, then "
    "validate(path=<file>) after rewriting its files."
)


# ---------------------------------------------------------------------------
# Rule labels — title + docs link for every rule id named in the reply
# ---------------------------------------------------------------------------


def _collect_rule_ids(node: JsonValue, out: set[str]) -> None:
    """Walk a JSON-shaped `validate` payload, collecting every string value found under a
    `rule` key — per-file findings, `top_rules`, workflow findings/relations, and
    `workflow.listed` all name their rule this way."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "rule" and isinstance(value, str) and value:
                out.add(value)
            else:
                _collect_rule_ids(value, out)
    elif isinstance(node, list):
        for item in node:
            _collect_rule_ids(item, out)


def rules_block(run: RunContext, payload: JsonObject) -> JsonObject:
    """`{<canonical rule id>: {"title": ..., "url": ...}}` for every rule id named anywhere in
    `payload`, once each. A rule id with neither a resolvable title nor a docs url is omitted.
    The key set is sorted for stability.
    """

    rule_ids: set[str] = set()
    _collect_rule_ids(payload, rule_ids)
    rules: JsonObject = {}
    for rule_id in rule_ids:
        label = rule_label(run, rule_id)
        if label:
            rules[rule_id] = {**label}
    return dict(sorted(rules.items()))


def with_rule_labels(run: RunContext, payload: JsonObject) -> JsonObject:
    """Add a top-level `rules` map (title + docs url, once per rule id) to a `validate`
    reply. A no-op when `payload` carries no rule id to label (error / needs_install
    shapes, or an empty result)."""
    rules = rules_block(run, payload)
    if not rules:
        return payload
    return {**payload, "rules": rules}


def _group_listed(listed: JsonValue) -> JsonValue:
    """`workflow.listed` grouped by its reason code, one group per distinct code in
    first-seen order: `{"code": <code>, "reason": <sentence>, "rules": [<rule entry>, ...]}`, a rule
    entry being `{"rule": <id>, "count": <n>}` plus `"files": [...]` when the listing names files.
    The sentence is the cli's own wording for the code (`listed_reason_text`); several rules
    commonly share one reason, so grouping them removes the repeated text instead of
    repeating it once per rule. The code stays on each group, so a reader can act on it without
    matching the sentence."""
    if not isinstance(listed, list):
        return listed
    order: list[str] = []
    groups: dict[str, JsonObject] = {}
    rules_of: dict[str, list[JsonValue]] = {}
    for entry in listed:
        if not isinstance(entry, dict):
            continue
        code = str(entry.get("reason") or "")
        if code not in groups:
            rules_of[code] = []
            groups[code] = {"code": code, "reason": listed_reason_text(code), "rules": rules_of[code]}
            order.append(code)
        row: JsonObject = {"rule": entry.get("rule", ""), "count": entry.get("count", 0)}
        if entry.get("files"):
            row["files"] = entry["files"]
        rules_of[code].append(row)
    return [groups[code] for code in order]


def _workflow_index(workflow: JsonValue) -> JsonValue:
    """The workflow as an index: each location without its findings/relations (those come with
    `remedy_brief(path, location)`), each with a true `finding_count`, and `listed` grouped by
    its reason code (`_group_listed`) instead of repeated once per rule. A workflow with
    no location list keeps its other keys as they are, with `listed` grouped the same way.

    A targeted workflow (`workflow.targets` present) is indexed the same way here;
    `_with_targeted_detail` then puts its locations' `findings` and `relations` back when the
    whole reply still fits `_TARGETED_REPLY_MAX_CHARS`."""
    if not isinstance(workflow, dict):
        return workflow
    if "preservation_contract" in workflow:
        workflow = {k: v for k, v in workflow.items() if k != "preservation_contract"}
    raw_locations = workflow.get("locations")
    if not isinstance(raw_locations, list):
        if "listed" not in workflow:
            return workflow
        return {**workflow, "listed": _group_listed(workflow["listed"])}
    locations: list[JsonValue] = []
    for loc in raw_locations:
        if not isinstance(loc, dict):
            locations.append(loc)
            continue
        entry = {k: loc[k] for k in LOCATION_INDEX_KEYS if k in loc}
        entry["finding_count"] = sum(1 for _ in walk_findings(as_list(loc.get("findings")))) + len(
            as_list(loc.get("relations"))
        )
        locations.append(entry)
    index: JsonObject = {k: v for k, v in workflow.items() if k != "locations"}
    index["locations"] = locations
    if "listed" in index:
        index["listed"] = _group_listed(index["listed"])
    return index


def _with_targeted_detail(reply: JsonObject, raw_workflow: JsonValue) -> JsonObject:
    """`reply` (its workflow already an index) with every location's `findings` and `relations`
    put back from `raw_workflow`, when the workflow is targeted and the whole reply, without its
    `rules` map, then stays within `_TARGETED_REPLY_MAX_CHARS`. Otherwise the reply stays an
    index, and `truncated.hint` names `remedy_brief(path, location,
    targets)` for the findings."""
    if not isinstance(raw_workflow, dict) or "targets" not in raw_workflow:
        return reply
    index = reply.get("workflow")
    raw_locations = raw_workflow.get("locations")
    if not isinstance(index, dict) or not isinstance(raw_locations, list):
        return reply
    detailed = [
        {**entry, **{k: raw[k] for k in _TARGETED_DETAIL_KEYS if k in raw}}
        if isinstance(raw, dict) and isinstance(entry, dict)
        else entry
        for entry, raw in zip(as_list(index.get("locations")), raw_locations, strict=True)
    ]
    candidate = {**reply, "workflow": {**index, "locations": detailed}}
    if len(compact_json(candidate)) <= _TARGETED_REPLY_MAX_CHARS:
        return candidate
    return {**reply, "truncated": {**as_object(reply.get("truncated")), "hint": _TARGETED_INDEX_HINT}}


def _truncated_block(
    *,
    findings: tuple[int, int],
    files: tuple[int, int],
    cross_file: tuple[int, int],
    cross_file_coordinates: tuple[int, int],
    workflow_present: bool,
) -> JsonObject:
    """The `truncated` marker: true counts + the `full=true` hint (workflow-first when a workflow is present).

    Each `(shown, total)` pair covers one bounded list — findings, files, `cross_file`,
    `cross_file_coordinates` — so a growing envelope's cut lists add a pair, not a new
    parameter apiece.
    """
    findings_shown, findings_total = findings
    files_shown, files_total = files
    cross_file_shown, cross_file_total = cross_file
    coord_shown, coord_total = cross_file_coordinates
    hint = (
        "Workflow view: call remedy_brief(path, location) for each location in `workflow.locations`, "
        "one kind at a time, then validate(path=<file>) after rewriting a location's files. Per-finding "
        "detail is behind validate(path, full=true)."
        if workflow_present
        else "Bounded view. Call validate(path, full=true) for every finding and location."
    )
    block: JsonObject = {
        "findings_shown": findings_shown,
        "findings_total": findings_total,
        "files_shown": files_shown,
        "files_total": files_total,
        "cross_file_shown": cross_file_shown,
        "cross_file_total": cross_file_total,
        "hint": hint,
    }
    if coord_total:
        block["cross_file_coordinates_shown"] = coord_shown
        block["cross_file_coordinates_total"] = coord_total
    return block


def _bound_files(files: JsonObject, *, per_file_limit: int, max_files: int) -> tuple[JsonObject, int]:
    """Top-N findings per file over the first `max_files` files; returns `(kept, findings_shown)`."""
    kept: JsonObject = {}
    shown = 0
    for index, (file_path, raw_entry) in enumerate(files.items()):
        if index >= max_files:
            break
        entry = as_object(raw_entry)
        findings = as_list(entry.get("findings"))
        if len(findings) > per_file_limit:
            entry = {**entry, "findings": findings[:per_file_limit]}
        shown += len(as_list(entry.get("findings")))
        kept[file_path] = entry
    return kept, shown


class _BoundList(NamedTuple):
    """A capped enumeration list plus its shown/total counts, as one local instead of three —
    `bound_validate_payload` holds one of these per capped list (`cross_file`,
    `cross_file_coordinates`) rather than a `kept`/`shown`/`total` name apiece."""

    kept: list[JsonValue]
    shown: int
    total: int


def _bound_list(items: JsonValue, limit: int) -> _BoundList:
    """Top-`limit` slice of an enumeration list (`cross_file` / `cross_file_coordinates`)."""
    full = as_list(items)
    kept = full[:limit]
    return _BoundList(kept, len(kept), len(full))


def _set_or_drop_cut_list(bounded: JsonObject, key: str, bl: _BoundList) -> None:
    """After a cap, set `bounded[key]` to the kept slice, drop the key when the cap emptied
    it, or leave it as the payload's original full list (already present via the `{**payload,
    ...}` spread) when nothing was actually cut."""
    if bl.shown < bl.total:
        if bl.kept:
            bounded[key] = bl.kept
        else:
            del bounded[key]


_SCORE_MOVING = (LeverageTier.GATE_MOVER, LeverageTier.CONDITIONAL)


def _compression(payload: JsonObject) -> JsonObject | None:
    """How much the rewrite list compresses the findings, counted before the per-file findings
    are withheld: `{findings, locations, moves_score, cosmetic}`. `findings` is the per-file
    findings plus the cross-file rows (the location findings are the same ones, not added);
    `moves_score` counts those rows graded `gate_mover` or `conditional`, `cosmetic` the rest.
    `None` when the reply carries no workflow."""
    workflow = payload.get("workflow")
    if not isinstance(workflow, dict):
        return None
    locations = workflow.get("locations")
    if not isinstance(locations, list):
        return None
    files = as_object(payload.get("files"))
    rows = [f for entry in files.values() for f in as_list(as_object(entry).get("findings"))] + as_list(
        payload.get("cross_file")
    )
    moves_score = sum(1 for r in rows if isinstance(r, dict) and resolve_row_leverage(r) in _SCORE_MOVING)
    return {
        "findings": len(rows),
        "locations": len(locations),
        "moves_score": moves_score,
        "cosmetic": len(rows) - moves_score,
    }


def bound_validate_payload(run: RunContext, payload: JsonObject, **limits: int) -> JsonObject:
    """`_bounded_payload` plus the reply's `compression` block, counted from the unbounded payload."""
    bounded = {k: v for k, v in _bounded_payload(run, payload, **limits).items() if k != "file_scores"}
    compression = _compression(payload)
    return {**bounded, "compression": compression} if compression else bounded


def _bounded_payload(
    run: RunContext,
    payload: JsonObject,
    *,
    per_file_limit: int = _ENVELOPE_PER_FILE_LIMIT,
    max_files: int = _ENVELOPE_MAX_FILES,
    cross_file_limit: int = _ENVELOPE_CROSS_FILE_LIMIT,
    cross_file_coord_limit: int = _ENVELOPE_CROSS_FILE_COORD_LIMIT,
) -> JsonObject:
    """Bound a `validate` JSON payload to a top-N-per-file / top-files envelope.

    Keeps every aggregate field (`stats`, `surface_health`, `level`, `tier`, `quality`,
    `pro`) untouched — those drive the slash-command opening move and the fix-walk pacing —
    and caps the enumerated `files` findings, `cross_file` and `cross_file_coordinates` rows.
    Each retained file keeps its true `count`, so a consumer sees how many findings exist
    even when the list is truncated. A `truncated` block signals when the view is bounded and
    names the `full=true` opt-in, with a `cross_file_coordinates_shown`/`_total` pair added
    whenever that list itself was cut. Error / needs-install payloads (no `files` map) pass
    through.

    The paid `workflow` (when present) is an index: every location — order, tier, element,
    kind, loading, files, importance, and a true `finding_count` — with no findings or
    relations; `remedy_brief(path, location)` serves those. `listed` is grouped by its
    reason code (`{"reason": <sentence>, "rules": [{"rule", "count"}, ...]}`) instead of
    repeating the same sentence once per rule; the code stays on the ungrouped `-f json` /
    `full=true` shape.

    Every reply also carries a top-level `rules` map (`with_rule_labels`) — a title + docs
    link for every rule id still named anywhere in the (possibly bounded) reply, so a coding
    agent never has to show a bare rule code.
    """
    files = payload.get("files")
    if not isinstance(files, dict) or not (files or payload.get("cross_file") or payload.get("cross_file_coordinates")):
        # A targeted reply can legitimately have no `files` content and no `cross_file` /
        # `cross_file_coordinates` (every targeted file is clean) while still carrying a
        # `workflow` with more locations than the small-reply budget allows — the index still
        # applies so those locations drop their `findings`/`relations`, same as the
        # non-early-return path below.
        indexed_workflow = _workflow_index(payload.get("workflow"))
        if indexed_workflow is payload.get("workflow"):
            return with_rule_labels(run, payload)
        return with_rule_labels(
            run, _with_targeted_detail({**payload, "workflow": indexed_workflow}, payload.get("workflow"))
        )

    workflow = _workflow_index(payload.get("workflow"))
    # A paid response carries the remediation `workflow` — the location index the coding
    # agent walks one kind at a time. The per-finding enumeration is then the `ails check -v`
    # shape riding along beside it, and it dominated the envelope. With a workflow present
    # each file keeps its true `count` (+ `regime`) and drops its finding list; the
    # enumeration stays one `full=true` call away.
    workflow_present = isinstance(workflow, dict) and bool(workflow.get("locations"))
    # Workflow-first: the enumerated findings and cross-file rows are withheld (each
    # surviving file row keeps its true `count` + `regime`), and the file-row cap still
    # applies — the rows are ordered by finding count, so the first `max_files` are the
    # top-N and a large surface cannot grow the reply linearly with its file count.
    # `cross_file_coordinates` never rides beside a paid `workflow` in practice (the two are
    # tier-exclusive), but it is zeroed here too so a payload carrying both is never the one
    # shape this leaves uncapped.
    if workflow_present:
        per_file_limit = cross_file_limit = cross_file_coord_limit = 0

    kept, findings_shown = _bound_files(files, per_file_limit=per_file_limit, max_files=max_files)
    findings_total = sum(len(as_list(as_object(entry).get("findings"))) for entry in files.values())
    cross_file = _bound_list(payload.get("cross_file"), cross_file_limit)
    coordinates = _bound_list(payload.get("cross_file_coordinates"), cross_file_coord_limit)

    if (
        findings_shown == findings_total
        and len(kept) == len(files)
        and workflow is payload.get("workflow")
        and cross_file.shown == cross_file.total
        and coordinates.shown == coordinates.total
    ):
        return with_rule_labels(run, payload)

    bounded: JsonObject = {**payload, "files": kept}
    if workflow is not payload.get("workflow"):
        bounded["workflow"] = workflow
    _set_or_drop_cut_list(bounded, "cross_file", cross_file)
    _set_or_drop_cut_list(bounded, "cross_file_coordinates", coordinates)
    bounded["truncated"] = _truncated_block(
        findings=(findings_shown, findings_total),
        files=(len(kept), len(files)),
        cross_file=(cross_file.shown, cross_file.total),
        cross_file_coordinates=(coordinates.shown, coordinates.total),
        workflow_present=workflow_present,
    )
    return with_rule_labels(run, _with_targeted_detail(bounded, payload.get("workflow")))


# ---------------------------------------------------------------------------
# remedy_brief — assemble the reply from its already-shaped parts
# ---------------------------------------------------------------------------


def remedy_brief_payload(
    *,
    location: JsonObject,
    edits: list[JsonObject],
    slots: list[JsonObject],
    guides: dict[str, dict[str, str]],
    ops: dict[str, str],
    refused: list[JsonObject],
    preservation_contract: str,
) -> JsonObject:
    """Assemble the `remedy_brief` reply from its already-shaped plain-dict parts.

    `edits` are exact block replacements to apply as written; `slots` are the few lines that need
    a decision, each rule's `guides` entry and each op's `ops` line saying how; `refused` lists
    the ops the plan does not carry. This function only shapes the envelope.
    """
    return {
        "location": location,
        "edits": [*edits],
        "slots": [*slots],
        "guides": {rule: {**guide} for rule, guide in guides.items()},
        "ops": {**ops},
        "refused": [*refused],
        "preservation_contract": preservation_contract,
        "next": (
            "Apply each edit as written, replacing its `before` text with its `after` text in the "
            "file at its absolute `path` (bottom to top within a file), then change only the slot "
            "lines, following each slot's op line and its rule's guide, then call validate with path "
            "set to each file's absolute `path` (never its relative `file` name — the healed project "
            "may not be the caller's own working directory); its conformance block says whether every "
            "listed change was made and nothing else changed, and its preservation block whether the "
            "rewrite kept everything."
        ),
    }


# ---------------------------------------------------------------------------
# Rule explanation — readable text for `explain`
# ---------------------------------------------------------------------------


def _join_match_value(val: JsonValue) -> str:
    """A match property's display text: a list joins into one comma-separated string (its
    Python repr otherwise leaked straight into the explain text), a scalar renders as-is."""
    return ", ".join(str(v) for v in val) if isinstance(val, list) else str(val)


def _rule_meta_line(rule_data: JsonObject) -> str:
    """The `severity: ... | category: ... | type: ... | scope: ... | <match property>: ...`
    line: severity always renders; `category` and the rule's own `type` render only when the
    caller's `rule_data` sets them (`explain_tool` always does); `match.type` renders as
    `scope:` and every other set match property follows, each list-valued one joined into
    readable text rather than left as a Python list repr."""
    meta = [f"severity: {rule_data.get('severity', 'medium')}"]
    category = rule_data.get("category")
    if category:
        meta.append(f"category: {category}")
    rule_type = rule_data.get("type")
    if rule_type:
        meta.append(f"type: {rule_type}")
    match = as_object(rule_data.get("match"))
    if match.get("type"):
        meta.append(f"scope: {_join_match_value(match['type'])}")
    for key, val in match.items():
        # `type` already rendered above as `scope:`; every other set MATCH_PROPERTIES entry
        # (content_format, loading_verb, link_source_type, ...) is single-sourced from the same
        # `serialize_match` dict `rules list` emits, so it must not go missing here.
        if key == "type":
            continue
        meta.append(f"{key}: {_join_match_value(val)}")
    return " | ".join(meta)


def _without_title_heading(text: str, title: str) -> str:
    """`text` without its level-1 heading that names `title` (already shown as the title line)."""
    tokens, offset = parse_blocks(text)
    shown = title.lower()
    dropped = {
        line
        for i, tok in enumerate(tokens)
        if tok.type == "heading_open"
        and tok.tag == "h1"
        and not tok.level
        and tok.map is not None
        and shown in tokens[i + 1].content.lower()
        for line in range(tok.map[0] + offset, tok.map[1] + offset)
    }
    return "\n".join(line for n, line in enumerate(file_lines(text)) if n not in dropped).strip()


def format_rule(rule_id: str, rule_data: JsonObject) -> str:
    """Format rule explanation as readable text for MCP.

    Unlike validate (which returns structured JSON for agent parsing), explain
    returns human-readable text since its purpose is explanation.
    """
    title = as_str(rule_data.get("title"))

    parts = [f"{rule_id} — {title}", _rule_meta_line(rule_data), ""]

    desc = as_str(rule_data.get("description"))
    if desc:
        body = _without_title_heading(desc.strip(), title)
        if body:
            parts.append(body)
            parts.append("")

    if "examples" in rule_data:
        examples = as_object(rule_data["examples"])
        pass_ex, fail_ex = as_str(examples.get("pass")), as_str(examples.get("fail"))
        if not pass_ex and not fail_ex:
            parts.append("Examples: none — this rule has no Pass / Fail examples.")
            parts.append("")
        else:
            parts.append("Examples:")
            if pass_ex:
                parts.append("Pass:")
                parts.append(pass_ex)
            if fail_ex:
                parts.append("Fail:")
                parts.append(fail_ex)
            parts.append("")

    checks = as_list(rule_data.get("checks"))
    if checks:
        parts.append("Checks:")
        parts.extend(f"  {as_object(c).get('id', '?')} ({as_object(c).get('type', '?')})" for c in checks)

    see_also = str_list(rule_data.get("see_also"))
    if see_also:
        parts.append("")
        parts.append("See also: " + ", ".join(see_also))

    return "\n".join(parts)
