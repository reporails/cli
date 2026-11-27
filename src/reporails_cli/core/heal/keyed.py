"""`ails check --heal` at the places findings name: build ops from the run, plan them, write, then check the write."""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

from reporails_cli.core.discovery.walk import safe_resolve
from reporails_cli.core.heal.conformance import check_plan
from reporails_cli.core.heal.file_io import read_lines, write_bytes
from reporails_cli.core.heal.plan import _touched, apply_edits, build_plan, leaving_lines
from reporails_cli.core.heal.preservation import check_rewrite, failed_checks, take_snapshot
from reporails_cli.core.lint.suppression import finding_surface
from reporails_cli.core.platform.contract.environment import EnvironmentFor
from reporails_cli.core.platform.contract.json_value import JsonObject, JsonValue, as_int
from reporails_cli.core.platform.dto.diagnostics import RemediationWorkflow, walk_findings
from reporails_cli.core.platform.dto.discovery import AgentSurfaceTables
from reporails_cli.core.platform.dto.heal import KeyedResult
from reporails_cli.core.platform.dto.heal_plan import Edit, HealOp, Plan, PlanOp, is_heal_op
from reporails_cli.core.platform.dto.ruleset import Atom, RulesetMap
from reporails_cli.core.platform.utils.file_read import read_file_bytes, read_file_text

logger = logging.getLogger(__name__)

_DESCRIPTIONS: dict[HealOp, str] = {
    "code": "Wrapped code in backticks",
    "unbold": "Replaced bold with italic",
    "italic": "Wrapped the constraint in italic",
    "split": "Gave each instruction its own sentence",
    "direct": "Dropped the hedge",
    "negation-form": "Rewrote Never as Do not",
    "move": "Moved the line",
    "dedupe": "Removed the repeated line",
}


def _aliases(path: str, target: Path) -> set[str]:
    p = Path(path)
    out = {path, str(safe_resolve(p)), Path(path).as_posix()}
    with contextlib.suppress(ValueError):
        out.add(str(p.relative_to(target)))
    return out


def mapped_path_resolver(files: Iterable[str], target: Path) -> Callable[[object], str | None]:
    """A function from any spelling of a mapped file's path (absolute, project-relative) to the mapped path."""
    table = {alias: f for f in files for alias in _aliases(f, target)}

    def resolve(name: object) -> str | None:
        if not isinstance(name, str):
            return None
        return table.get(name) or table.get(str(safe_resolve(target / name)))

    return resolve


def resolve_expect(expect: Mapping[str, JsonValue], resolve: Callable[[object], str | None]) -> dict[str, list[object]]:
    """`expect` with the file each coordinate names spelled as the mapped path."""
    out: dict[str, list[object]] = {}
    for key, value in expect.items():
        if isinstance(value, list | tuple) and value:
            head = resolve(value[0])
            out[key] = [head if head is not None else value[0], *value[1:]]
    return out


def heal_op(op: object, rule: str) -> HealOp | None:
    """The heal op a finding or relation names, or None when it names none to apply: no op, or `together`
    (known, and left to the reader). Any other op that is not a heal op is dropped with a warning that
    names the op and the rule."""
    if not op or op == "together":
        return None
    if is_heal_op(op):
        return op
    logger.warning("Dropped unknown heal op %r of rule %s: it is not an op heal can plan.", op, rule)
    return None


def build_ops(
    workflow: RemediationWorkflow,
    atoms_by_file: Mapping[str, list[Atom]],
    target: Path,
) -> tuple[list[PlanOp], set[tuple[str, int, int | None, str]]]:
    """The ops of the workflow: every finding, member and relation that carries an `op`, as the server sent it,
    and their keys (the places a decision may be asked)."""
    resolve = mapped_path_resolver(atoms_by_file, target)
    ops: list[PlanOp] = []
    for loc in workflow.locations:
        for f in walk_findings(loc.findings):
            file = resolve(f.file)
            op = heal_op(f.op, f.rule)
            if file is not None and op is not None:
                ops.append(PlanOp(f.rule, file, f.line, f.pi, op, resolve_expect(f.expect, resolve)))
        for r in loc.relations:
            file = resolve(r.file)
            op = heal_op(r.op, r.rule)
            if file is None or op is None:
                continue
            expect = resolve_expect(r.expect, resolve)
            partner = resolve(r.partner_file)
            if "keep" not in expect and partner is not None and r.partner_line:
                expect["keep"] = [partner, r.partner_line]
            ops.append(PlanOp(r.rule, file, r.line, None, op, expect))
    return ops, {(o.file, o.line, o.pi, o.op) for o in ops}


def _text(lines: list[str], endings: list[str], new: list[str], where: Mapping[int, int]) -> str:
    """The new lines joined, each with the ending of the original line it came from."""
    back = {n: o for o, n in where.items()}
    default = endings[0] if endings else "\n"
    unterminated = len(endings) < len(lines)
    out = []
    for i, line in enumerate(new):
        old = back.get(i)
        end = endings[old] if old is not None and old < len(endings) else default
        if i == len(new) - 1 and unterminated and old == len(lines) - 1:
            end = ""
        out.append(line + end)
    return "".join(out)


def _group(atoms: Iterable[Atom]) -> dict[str, list[Atom]]:
    out: dict[str, list[Atom]] = {}
    for a in atoms:
        out.setdefault(a.file_path, []).append(a)
    return out


def _partners(atoms_by_file: Mapping[str, list[Atom]]) -> dict[tuple[str, int], Atom]:
    return {(f, a.line): a for f, atoms in atoms_by_file.items() for a in atoms}


def drop_suppressed_ops(ops: Iterable[PlanOp], suppressed: Mapping[str, set[int]]) -> list[PlanOp]:
    """The ops on no line its author annotated with an `ails-disable-line` directive."""
    return [o for o in ops if o.line not in suppressed.get(o.file, set())]


def drop_suppressed_edits(plan: Plan, suppressed: Mapping[str, set[int]]) -> Plan:
    """The plan without any edit that touches an annotated line, so a reviewed line stays as it is."""
    kept = tuple(e for e in plan.edits if not _touched(e) & suppressed.get(e.file, set()))
    return Plan(kept, plan.slots, plan.refused)


def _readable(path: Path) -> tuple[list[str], list[str]] | None:
    try:
        lines, endings = read_lines(path)
    except (UnicodeDecodeError, OSError):
        logger.warning("%s is not readable UTF-8 text, so heal left it unchanged.", path)
        return None
    return lines, endings


def _plan_for(
    ruleset_map: RulesetMap,
    target: Path,
    workflow: RemediationWorkflow,
    raw: Mapping[str, tuple[list[str], list[str]]],
    sup: Mapping[str, set[int]],
) -> tuple[Plan, set[tuple[str, int, int | None, str]]]:
    """The plan for the eligible files `raw` holds, and the keys of the places a decision may be asked."""
    eligible = {f: a for f, a in _group(ruleset_map.atoms).items() if f in raw}
    ops, workflow_keys = build_ops(workflow, eligible, target)
    ops = drop_suppressed_ops((o for o in ops if o.file in raw), sup)
    plan = drop_suppressed_edits(build_plan(ops, eligible, {f: r[0] for f, r in raw.items()}, _partners(eligible)), sup)
    return plan, workflow_keys


def keyed_heal(
    ruleset_map: RulesetMap,
    target: Path,
    workflow: RemediationWorkflow,
    *,
    dry_run: bool,
    allowed_files: set[Path] | None,
    suppressed: Mapping[Path, set[int]] | None,
    remap: Callable[[list[Path]], RulesetMap | None],
    environment_for: EnvironmentFor,
    surface_tables: AgentSurfaceTables,
) -> KeyedResult:
    """Fix each finding at its own place, list the places left to a decision, and put back a file whose result
    departs from its plan (a re-map of the touched files is read; `dry_run` writes and checks nothing)."""
    result = KeyedResult()
    raw, sup = _eligible(_group(ruleset_map.atoms), allowed_files, suppressed or {}, surface_tables)
    plan, decision_keys = _plan_for(ruleset_map, target, workflow, raw, sup)
    result.decisions = [
        {"file": s.file, "line": s.line, "op": s.op, "rule": s.rule}
        for s in plan.slots
        if (s.file, s.line, s.pi, s.op) in decision_keys
    ]
    originals = {} if dry_run else _write(plan, raw)
    result.put_back = (
        _put_back(
            plan,
            raw,
            remap=remap,
            originals=originals,
            ruleset_map=ruleset_map,
            target=target,
            environment_for=environment_for,
        )
        if originals
        else []
    )
    result.fixes = [f for e in plan.edits if e.file not in {b["file"] for b in result.put_back} for f in _fixes(e)]
    return result


def _eligible(
    atoms_by_file: Mapping[str, list[Atom]],
    allowed_files: set[Path] | None,
    suppressed: Mapping[Path, set[int]],
    tables: AgentSurfaceTables,
) -> tuple[dict[str, tuple[list[str], list[str]]], dict[str, set[int]]]:
    """The mapped files heal may write, with their lines and endings, and the suppressed lines of each."""
    raw: dict[str, tuple[list[str], list[str]]] = {}
    sup: dict[str, set[int]] = {}
    for file in atoms_by_file:
        path = Path(file)
        if not path.is_file() or finding_surface(tables, file) == "config":
            continue
        resolved = safe_resolve(path)
        if allowed_files is not None and resolved not in allowed_files:
            continue
        read = _readable(path)
        if read is not None:
            raw[file] = read
            sup[file] = suppressed.get(resolved, set())
    return raw, sup


def _write(plan: Plan, raw: Mapping[str, tuple[list[str], list[str]]]) -> dict[str, bytes]:
    """Write each file's edits; the original bytes of every file written."""
    originals: dict[str, bytes] = {}
    for file in sorted({e.file for e in plan.edits}):
        lines, endings = raw[file]
        body, where = apply_edits(lines, [e for e in plan.edits if e.file == file])
        originals[file] = read_file_bytes(Path(file))
        write_bytes(Path(file), _text(lines, endings, body, where).encode("utf-8"))
    return originals


def _fixes(edit: Edit) -> list[JsonObject]:
    """One fix per op the edit carries: its own and each op folded into it."""
    return [
        {
            "rule_id": carried.rule,
            "file_path": edit.file,
            "line": edit.line,
            "description": _DESCRIPTIONS.get(carried.op, carried.op),
        }
        for carried in edit.ops
    ]


def _first_line(block: JsonObject, check: str) -> int:
    """The line of the first entry a failing preservation check lists (0 when it lists none)."""
    value = block.get(check)
    first = value[0] if isinstance(value, list) and value else None
    return as_int(first.get("line", 0), 0) if isinstance(first, dict) else 0


def _rewrite_failure(
    file: str,
    original: bytes,
    *,
    ruleset_map: RulesetMap,
    fresh: RulesetMap,
    target: Path,
    environment_for: EnvironmentFor,
    deduped: Iterable[int] = (),
) -> JsonObject | None:
    """The put-back entry for `file` when the preservation check fails its written text against its original;
    the lines in `deduped` are repeats the plan removes, so their going is no loss."""
    text = original.decode("utf-8", errors="replace")
    snapshot = take_snapshot(file, text, ruleset_map, None, deduped)
    written = read_file_text(Path(file), errors="replace")
    block = check_rewrite(
        snapshot, Path(file), fresh, written, score=None, scan_root=target, environment_for=environment_for
    )
    failed = failed_checks(block)
    if not failed:
        return None
    return {
        "file": file,
        "op": "",
        "rule": "",
        "line": _first_line(block, failed[0]),
        "check": f"preservation:{failed[0]}",
    }


REMAP_CHECK = "remap"


def put_back_line(entry: Mapping[str, JsonValue], file: str | None = None) -> str:
    """The line that names a file put back: `put back: <file> (<reason> line <n>)`, the reason being the
    plan's `<op> <rule>` it departed from, else the check that failed. `file` overrides the entry's path."""
    name = file if file is not None else entry.get("file", "")
    if entry.get("check") == REMAP_CHECK:
        return f"put back: {name} (the written file could not be re-mapped to check it)"
    reason = f"{entry['op']} {entry['rule']}" if entry.get("op") else str(entry.get("check", ""))
    return f"put back: {name} ({reason} line {entry.get('line', '')})"


def _put_back(
    plan: Plan,
    raw: Mapping[str, tuple[list[str], list[str]]],
    *,
    remap: Callable[[list[Path]], RulesetMap | None],
    originals: Mapping[str, bytes],
    ruleset_map: RulesetMap,
    target: Path,
    environment_for: EnvironmentFor,
) -> list[JsonObject]:
    """Re-map the written files, check each against its plan and with the rewrite check an agent's rewrite
    passes, and restore the original bytes of any that fail either; the entry names the check."""
    touched = sorted(originals)
    fresh_map = remap([Path(f) for f in touched])
    out: list[JsonObject] = []
    if fresh_map is None:
        for file in touched:
            write_bytes(Path(file), originals[file])
            out.append({"file": file, "op": "", "rule": "", "line": 0, "check": REMAP_CHECK})
        return out
    fresh = _group(fresh_map.atoms)
    for file in touched:
        one = Plan(tuple(e for e in plan.edits if e.file == file), tuple(s for s in plan.slots if s.file == file))
        found = check_plan(one, {file: raw[file][0]}, {file: read_lines(Path(file))[0]}, {file: fresh.get(file, ())})
        failure: JsonObject | None = (
            {"file": file, "op": found[0].op, "rule": found[0].rule, "line": found[0].line, "check": "conformance"}
            if found
            else _rewrite_failure(
                file,
                originals[file],
                ruleset_map=ruleset_map,
                fresh=fresh_map,
                target=target,
                environment_for=environment_for,
                deduped=leaving_lines(one),
            )
        )
        if failure is not None:
            write_bytes(Path(file), originals[file])
            out.append(failure)
    return out
