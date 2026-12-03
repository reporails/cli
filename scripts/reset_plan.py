#!/usr/bin/env python3
"""Decide which unit and integration tests a reset keeps or deletes, apply it, and prove no kill was lost.

    uv run python scripts/reset_plan.py plan --ui <report>[,<report>...] --test-map <map.json> \\
        [--topup <behave report>[,...]] [--root <repo>] --out plan.json
    uv run python scripts/reset_plan.py apply --plan plan.json --module <rel path> [--root <repo>] [--no-fix-imports]
    uv run python scripts/reset_plan.py check --plan plan.json --after <report>[,...] [--module <rel path>]
    uv run python scripts/reset_plan.py prune [--root <repo>]
    uv run python scripts/reset_plan.py rates --plan plan.json --before <report> --after <report>[,...] --out rates.md
    uv run python scripts/reset_plan.py attribution --plan plan.json [--extra <report>[,...]] \\
        [--topup <behave report>[,...] --tree REV [--report-tree PATH=REV ...]] --out attribution.json

`plan` merges the `proof_report.py` reports (union of modules and of kill lists; any number of reports, each
module probed in one of them is a probed module). Its candidates are every `tests/unit/` and
`tests/integration/` function the map build collected (`<map stem>.tests.json`). Every candidate is deleted
unless one keep reason holds, recorded as the kept function's `reason`:

  floor         a structural floor (`FLOORS`: layer, import and boundary rules), which a planted behaviour bug
                can never prove;
  tooling       a test of the maintainer scripts: its file imports a module of the repo's `scripts/`, or loads
                one by path from the `scripts` folder;
  cover         the greedy keep cover of U', the mutants a unit or integration test killed by name (in a run
                whose verdict is in `MEASURED_VERDICTS`) and no behave scenario of the `--topup` reports
                killed (most uncovered U' mutants first, then the tests grouped under the mutant's own module,
                then lexical order); a U' mutant a floor, a tooling test or a test outside the candidates also
                kills needs no cover;
  hung          a test that ran on a mutant only a unit or integration timeout (`hang`) caught, since any of
                them may be the one that hung.

A `--topup` scenario that timed out counts as a behave kill. Each candidate is grouped under the source module
where its ids run the most `|run` lines over every source module (the ownership file `<map stem>.owners.json`),
or under `UNOWNED` when they run none; the groups are the units `apply --module` deletes. Per group the plan
records, for a probed module, `killed_before` (every mutant key a unit or integration run killed, a timeout
counting as a kill) and `capped_survivors` (the surviving mutants some tier ran under a covering cap: a
killer may sit among the tests the cap left unrun).

`check_modules` lists every probed module with a killed-before mutant one of whose unit or integration killers
is deleted (the modules to re-probe, not only the owners that lost tests).

The unit of deletion is a test function: a parametrized id `f[...]` belongs to function `f`, and a function
is kept when any of its ids is kept. `apply` removes a group's delete list through the AST (decorators
included, an emptied class or file goes too, except a file another `tests/` file still imports: it stays
as a helpers-only module and the printed line names it with its importers), fixes the imports of the
touched files and writes
`tests/proof/reset/<module-slug>.json`. `check` merges the after reports (unit and integration re-probes and
behave top-up reports alike), lists the killed-before mutants they no longer kill and exits 1 when there are
any, 2 when they lack the module or one of the mutants; without `--module` it checks every module of the
plan's `check_modules`.

`prune` runs once after the last `apply`: an emptied file `apply` kept for an importer that a later `apply`
deleted is left with no reader. It deletes every `tests/**/test_*.py` file holding no test that no other
`tests/` file imports, round by round until nothing changes, and prints each deleted file with its round.

`rates` writes a markdown table of every `check_modules` module's unit, integration, behave and any-tier kill
rates before the cut (the report the plan was cut from) and after it (the merged after reports); a tier's
after count is what the after reports measured for the planted mutants, a mutant they do not hold counts as
surviving, and the behave rate carries over. It exits 2 naming a module the after reports lack.
`attribution` writes, per kept function, its group, keep reason, U' keys and the kills the `--extra` reports
record for its ids. With `--topup` (behave reports over the U' mutants) and `--tree` (the git revision they
ran on; `--report-tree PATH=REV` sets one report's own revision; an unresolvable one is refused), each
function also gets `behave`: per U' key, in order, the behave verdict, `ran` and `covering` the top-up
reports record and the tree they ran on, or `pending` with nulls when no top-up report holds the key. A
`caught` or timed-out run on any report wins, else the run with the larger `ran`; the `--tree` reports'
run wins over any other tree's. The printed line then tallies the cover functions: with a recorded miss (a
key `survived` or `uncovered`, on any tree), else pending, else every key caught on `--tree`, else every
key caught with one on another tree.

This script runs no mutation and no test.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
from functools import partial
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from proof_report import SRC_PREFIX, _load_sibling, _planted, _rate, killers_by_tier

test_coverage_map = _load_sibling("test_coverage_map")
_TIERS = ("unit", "integration")
_TIER_DIRS = ("tests/unit/", "tests/integration/")
_RESET_DIR = Path("tests/proof/reset")
UNOWNED = "(unowned)"
# structural floors: layer, import and boundary rules that a planted behaviour bug can never prove
FLOORS = (
    "tests/unit/architecture/",
    "tests/unit/test_client_holds_no_grading.py",
    "tests/unit/test_import_boundary.py",
    "tests/unit/test_no_public_fix_gate.py",
    "tests/unit/test_release_snippets_bind.py",
)
_PATH_LOADERS = frozenset({"spec_from_file_location", "_load_sibling"})
_SCRIPTS_PATH = re.compile(r"(?:[^\s/]*/)*scripts/([\w.-]+)")


# --- reports ----------------------------------------------------------------------------------


def key_dict(record: dict[str, Any]) -> dict[str, Any]:
    """The raw key of a mutant record: its `key` dict when it has one, else built from its fields."""
    key = record.get("key")
    if isinstance(key, dict):
        return key
    return {f: record[f] for f in ("line", "col", "operator", "replacement")}


def canon_key(module: str, key: dict[str, Any]) -> str:
    """The string identity of a raw `key` within `module`, for set operations."""
    return f"{module}:{json.dumps(key, sort_keys=True)}"


def mutant_key(record: dict[str, Any]) -> str:
    """The identity of one planted mutant: its module plus its canonicalised `key`."""
    return canon_key(record["module"], key_dict(record))


def merge_reports(paths: list[Path]) -> dict[str, dict[str, Any]]:
    """`{module: {"kill_rate", "mutants", "hung", "capped", "raw", "runs"}}` over the reports.

    `mutants` is `{key: {tier: set of killing test ids}}`, a tier's ids read only from a run whose verdict is
    in `MEASURED_VERDICTS` (a run that broke or timed out names no killer); `hung` is `{key: {tier: set of
    the ids that ran, or None when the report does not say}}` for the tiers whose run timed out (a kill no
    test is named for); `capped` holds the keys some report ran under a covering cap; `runs` is `{key:
    {tier: {"verdict", "ran", "covering"}}}`, one run per tier (`_merge_run`). A module that is not `probed`
    (or has no mutant list) is left out. The lists of one mutant that several reports name are unioned.
    """
    merged: dict[str, dict[str, Any]] = {}
    for path in paths:
        report = json.loads(path.read_text(encoding="utf-8"))
        for module, entry in report.get("modules", {}).items():
            if entry.get("status", "probed") != "probed" or "mutants" not in entry:
                continue
            slot = merged.setdefault(
                module,
                {
                    "kill_rate": entry.get("kill_rate", {}),
                    "mutants": {},
                    "hung": {},
                    "capped": set(),
                    "raw": {},
                    "runs": {},
                },
            )
            for record in entry["mutants"]:
                key = canon_key(module, key_dict(record))
                slot["raw"][key] = key_dict(record)
                kills = slot["mutants"].setdefault(key, {})
                for tier, ids in killers_by_tier(record).items():
                    kills.setdefault(tier, set()).update(ids)
                for tier, result in record.get("tiers", {}).items():
                    if result.get("verdict") == "hang":
                        _merge_hang(slot["hung"].setdefault(key, {}), tier, result.get("ran_ids"))
                    _merge_run(slot["runs"].setdefault(key, {}), tier, result)
                if record.get("capped"):
                    slot["capped"].add(key)
    return merged


# the run verdicts that kill a mutant: a named failure, or a timeout
_KILL_VERDICTS = ("caught", "hang")


def _run_rank(run: dict[str, Any]) -> tuple[bool, int]:
    """A run's merge rank: a killing run (`_KILL_VERDICTS`) over any other, then the larger `ran`."""
    return run["verdict"] in _KILL_VERDICTS, run["ran"] or 0


def _merge_run(runs: dict[str, dict[str, Any]], tier: str, result: dict[str, Any]) -> None:
    """Keep one run of `tier` in `runs`: the higher `_run_rank` (the first one read on a tie)."""
    run = {"verdict": result.get("verdict"), "ran": result.get("ran"), "covering": result.get("covering")}
    if tier not in runs or _run_rank(run) > _run_rank(runs[tier]):
        runs[tier] = run


def _merge_hang(hung: dict[str, set[str] | None], tier: str, ran: list[str] | None) -> None:
    """Add one timed-out run of `tier` to `hung`; an unknown ran set stays unknown."""
    if ran is None:
        hung[tier] = None
    elif tier not in hung:
        hung[tier] = set(ran)
    elif (known := hung[tier]) is not None:
        known.update(ran)


def _paths(spec: str) -> list[Path]:
    return [Path(p) for p in spec.split(",") if p]


def _killed(entry: dict[str, Any], key: str, tier: str | None = None) -> bool:
    """Whether `tier` (any tier when None) killed `key`: a test failed by name, or a run timed out."""
    kills, hung = entry["mutants"][key], entry["hung"].get(key, {})
    if tier is None:
        return any(kills.values()) or bool(hung)
    return bool(kills.get(tier)) or tier in hung


def function_id(test_id: str) -> str:
    """The test function a node id belongs to: the id without its parametrize suffix."""
    return test_id.split("[", 1)[0]


# --- plan -------------------------------------------------------------------------------------


def is_floor(test_id: str) -> bool:
    """Whether `test_id` (a node id or a function id) sits in a structural floor of `FLOORS`."""
    return test_id.startswith(FLOORS)


def _str_value(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _scripts_path_names(node: ast.AST) -> set[str]:
    """The file names `node` names under a `scripts` folder: `<x> / "scripts" / "<name>"`,
    `<x> / "scripts/<name>"`, or a string that is one path ending in `scripts/<name>`."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div) and (right := _str_value(node.right)):
        left = node.left
        if isinstance(left, ast.BinOp) and isinstance(left.op, ast.Div) and _str_value(left.right) == "scripts":
            return {right}
        return set()
    match = _SCRIPTS_PATH.fullmatch(_str_value(node) or "")
    return {match.group(1)} if match else set()


def is_tooling_source(source: str, script_files: set[str]) -> bool:
    """Whether a test file's `source` tests a maintainer script.

    `script_files` are the file names in the repo's `scripts/` folder. The source tests one when it imports a
    `.py` one by module name (reached through `sys.path`), names one by path under a `scripts` folder (a path
    join, or a path string ending in `scripts/<name>`, a shell script included), or loads a module by path
    (`spec_from_file_location`, `_load_sibling`) and joins a path onto the `scripts` folder. A mention of the
    word `scripts`, or of a file the repo's `scripts/` does not hold, does not count.
    """
    modules = {name.removesuffix(".py") for name in script_files if name.endswith(".py")}
    imported: set[str] = set()
    named: set[str] = set()
    loads_by_path = joins_scripts = False
    for node in ast.walk(ast.parse(source)):
        named |= _scripts_path_names(node)
        if isinstance(node, ast.Import):
            imported |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            imported.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            loads_by_path |= name in _PATH_LOADERS
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            joins_scripts |= _str_value(node.right) == "scripts"
    return bool(imported & modules) or bool(named & script_files) or (loads_by_path and joins_scripts)


def tooling_functions(root: Path, functions: set[str]) -> set[str]:
    """The `functions` whose test file under `root` tests a maintainer script (`is_tooling_source`)."""
    folder = root / "scripts"
    script_names = {p.name for p in folder.iterdir() if p.is_file()} if folder.is_dir() else set()
    tooling: set[str] = set()
    for file in sorted({f.split("::", 1)[0] for f in functions}):
        path = root / file
        if path.is_file() and is_tooling_source(path.read_text(encoding="utf-8"), script_names):
            tooling |= {f for f in functions if f.split("::", 1)[0] == file}
    return tooling


def _load_tests(test_map: Path) -> tuple[dict[str, str], dict[str, list[str]]]:
    """`({function: owner module}, {function: node ids})` for every collected unit and integration test.

    The functions come from the collected-ids file beside `test_map`. The owner is the source module (any
    module, probed or not) where the function's ids run the most `|run` lines, from the ownership file beside
    `test_map`; a function whose ids run no source line has no owner.
    """
    for sidecar in (test_coverage_map.sidecar_path(test_map), test_coverage_map.owners_path(test_map)):
        if not sidecar.is_file():
            raise ValueError(f"no {sidecar.name} beside the test map; rebuild the map with test_coverage_map")
    ids: dict[str, set[str]] = {}
    for test_id in json.loads(test_coverage_map.sidecar_path(test_map).read_text(encoding="utf-8")):
        if test_id.startswith(_TIER_DIRS):
            ids.setdefault(function_id(test_id), set()).add(test_id)
    lines: dict[str, dict[str, int]] = {}
    owners = json.loads(test_coverage_map.owners_path(test_map).read_text(encoding="utf-8"))
    for test_id, per_file in owners.items():
        func = function_id(test_id)
        if func not in ids:
            continue
        counts = lines.setdefault(func, {})
        for rel, n in per_file.items():
            module = rel.removeprefix(f"{SRC_PREFIX}/")
            counts[module] = counts.get(module, 0) + n
    owner = {f: min(c, key=lambda m: (-c[m], m)) for f, c in lines.items() if c}
    return owner, {f: sorted(v) for f, v in ids.items()}


def _greedy_cover(needs: dict[str, set[str]], key_module: dict[str, str], group: dict[str, str]) -> list[str]:
    """Functions chosen to kill every key in `needs` (`{key: killer functions}`), most uncovered keys first."""
    uncovered = {k for k, killers in needs.items() if killers}

    def _score(func: str, open_keys: frozenset[str]) -> tuple[int, int, str]:
        hit = kills[func] & open_keys
        return (-len(hit), -sum(key_module[k] == group[func] for k in hit), func)

    kills: dict[str, set[str]] = {}
    for key, killers in needs.items():
        for func in killers:
            kills.setdefault(func, set()).add(key)
    chosen: list[str] = []
    while uncovered:
        best = min((f for f in kills if kills[f] & uncovered), key=partial(_score, open_keys=frozenset(uncovered)))
        chosen.append(best)
        uncovered -= kills[best]
    return sorted(chosen)


def _hung_ran(entry: dict[str, Any], key: str) -> set[str] | None:
    """The functions that ran on `key` in a unit or integration run that timed out; None when none timed out.

    Raises `ValueError` naming the mutant when a timed-out run's report does not record the ids that ran.
    """
    hung = entry["hung"].get(key, {})
    if not any(tier in hung for tier in _TIERS):
        return None
    ran: set[str] = set()
    for tier in _TIERS:
        if tier in hung:
            ids = hung[tier]
            if ids is None:
                raise ValueError(f"a {tier} run timed out on {key} and its report does not record the ids that ran")
            ran |= {function_id(t) for t in ids if t.startswith(_TIER_DIRS)}
    return ran


def build_plan(
    reports: dict[str, dict[str, Any]],
    owner: dict[str, str],
    ids: dict[str, list[str]],
    behave_killed: set[str],
    tooling: set[str],
) -> dict[str, Any]:
    """The plan over the merged reports, the collected functions and their owners, the keys a behave top-up
    killed and the functions that test a maintainer script.

    Every function of `ids` is deleted unless a keep reason (`floor`, `tooling`, `cover`, `hung`) holds. A
    mutant no test named a kill for in a unit or integration run, which such a run's timeout killed and no
    behave top-up killed, keeps every unit and integration test that ran on it. Raises `ValueError` naming
    such a mutant when its report does not record the ids that ran.
    """
    candidates = set(ids)
    group = {f: owner.get(f, UNOWNED) for f in candidates}
    reason = {f: "floor" for f in candidates if is_floor(f)}
    reason |= {f: "tooling" for f in candidates & tooling if f not in reason}
    key_module: dict[str, str] = {}
    u_prime: dict[str, list[str]] = {m: [] for m in reports}
    killers: dict[str, set[str]] = {}
    needs: dict[str, set[str]] = {}
    hung_keep: dict[str, set[str]] = {}
    for module, entry in reports.items():
        for key, kills in entry["mutants"].items():
            key_module[key] = module
            named = {function_id(t) for tier in _TIERS for t in kills.get(tier, ()) if t.startswith(_TIER_DIRS)}
            killers[key] = named
            if key in behave_killed:
                continue
            if named:
                u_prime[module].append(key)
                # a floor, a tooling test or a test outside the candidates stays, and covers the mutant
                needs[key] = set() if any(f not in candidates or f in reason for f in named) else named
            elif (ran := _hung_ran(entry, key)) is not None:
                hung_keep[key] = ran
    for func in _greedy_cover(needs, key_module, group):
        reason[func] = "cover"
    for funcs in hung_keep.values():
        reason |= {f: "hung" for f in funcs & candidates if f not in reason}
    deleted_all = candidates - reason.keys()
    check_modules = sorted({key_module[k] for k, funcs in killers.items() if funcs & deleted_all})
    modules: dict[str, Any] = {}
    for name in sorted(set(reports) | set(group.values())):
        entry = reports.get(name)
        mine = sorted(f for f, g in group.items() if g == name)
        deleted = [f for f in mine if f in deleted_all]
        mine_u_prime = sorted(u_prime.get(name, []))
        capped = sorted(k for k in entry["capped"] if not _killed(entry, k)) if entry else []
        modules[name] = {
            "kill_rate": {t: r for t, r in entry["kill_rate"].items() if t in _TIERS} if entry else {},
            "u_prime": mine_u_prime,
            "keep": [
                {
                    "function": f,
                    "ids": ids[f],
                    "reason": reason[f],
                    "u_prime": sorted(k for k in needs if f in killers[k]),
                    "hung": sorted(k for k, v in hung_keep.items() if f in v),
                }
                for f in mine
                if f in reason
            ],
            "delete": deleted,
            "delete_ids": [i for f in deleted for i in ids[f]],
            "killed_before": [entry["raw"][k] for k in sorted(entry["mutants"]) if _killed(entry, k)] if entry else [],
            "capped_survivors": {"count": len(capped), "keys": [entry["raw"][k] for k in capped] if entry else []},
        }
    return {"modules": modules, "owners": dict(sorted(group.items())), "check_modules": check_modules}


def _summary(plan: dict[str, Any], skipped: int) -> str:
    """The plan's printed summary: groups, kept functions by reason, deletions by tier, capped survivors."""
    groups = plan["modules"].values()
    reasons = [k["reason"] for m in groups for k in m["keep"]]
    by_reason = ", ".join(f"{r} {reasons.count(r)}" for r in ("cover", "hung", "floor", "tooling"))
    deleted = [f for m in groups for f in m["delete"]]
    by_tier = " / ".join(
        f"{tier} {sum(f.startswith(d) for f in deleted)}" for tier, d in zip(_TIERS, _TIER_DIRS, strict=True)
    )
    capped = sum(m["capped_survivors"]["count"] for m in groups)
    return (
        f"plan: {len(plan['modules'])} groups, keep {len(reasons)} functions ({by_reason}), "
        f"delete {len(deleted)} ({by_tier}), skipped {skipped}, "
        f"{capped} capped survivors (a killer may sit among the tests the cap left unrun)"
    )


def cmd_plan(args: argparse.Namespace) -> int:
    try:
        reports = merge_reports(_paths(args.ui))
        skipped: list[str] = []
        for path in _paths(args.ui):
            skipped += [m for m in json.loads(path.read_text(encoding="utf-8")).get("modules", {}) if m not in reports]
        owner, ids = _load_tests(args.test_map)
        behave_killed: set[str] = set()
        if args.topup:
            for entry in merge_reports(_paths(args.topup)).values():
                hung = entry["hung"]
                behave_killed |= {
                    k for k, v in entry["mutants"].items() if v.get("behave") or "behave" in hung.get(k, {})
                }
        plan = build_plan(reports, owner, ids, behave_killed, tooling_functions(args.root, set(ids)))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    plan["skipped"] = sorted(set(skipped))
    plan["topup"] = bool(args.topup)
    args.out.write_text(json.dumps(plan, indent=1) + "\n", encoding="utf-8")
    print(_summary(plan, len(set(skipped))))
    print(f"check after apply: {len(plan['check_modules'])} modules: {', '.join(plan['check_modules'])}")
    return 0


# --- apply ------------------------------------------------------------------------------------


def _holds_test(node: ast.stmt) -> bool:
    """Whether `node` is a `test_*` function or a class holding one, at any nesting depth."""
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
        return node.name.startswith("test_")
    if isinstance(node, ast.ClassDef):
        return any(_holds_test(n) for n in node.body)
    return False


def _doomed(body: list[ast.stmt], path: tuple[str, ...], targets: set[tuple[str, ...]]) -> list[ast.stmt]:
    """The statements of `body` to remove: targeted functions, and targeted classes left holding no test."""
    doomed: list[ast.stmt] = []
    for node in body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            if (*path, node.name) in targets:
                doomed.append(node)
        elif isinstance(node, ast.ClassDef):
            inner = _doomed(node.body, (*path, node.name), targets)
            if inner and not any(_holds_test(n) for n in node.body if n not in inner):
                doomed.append(node)
            else:
                doomed.extend(inner)
    return doomed


def _span(node: ast.stmt) -> tuple[int, int]:
    decorators = getattr(node, "decorator_list", [])
    start = min([node.lineno, *(d.lineno for d in decorators)])
    return start, node.end_lineno or node.lineno


def _removals(tree: ast.Module, doomed: list[ast.stmt]) -> list[tuple[int, int, bool]]:
    """`(start, end, has_live_next)` per removed statement (1-based, inclusive), from the last to the first."""
    out: list[tuple[int, int, bool]] = []

    def visit(body: list[ast.stmt]) -> None:
        for i, node in enumerate(body):
            if node in doomed:
                live_next = any(n not in doomed for n in body[i + 1 :])
                out.append((*_span(node), live_next))
            elif isinstance(node, ast.ClassDef):
                visit(node.body)

    visit(tree.body)
    return sorted(out, reverse=True)


def remove_functions(source: str, targets: set[tuple[str, ...]]) -> tuple[str, int]:
    """`source` without the functions at `targets` (class path plus name), and how many statements went."""
    tree = ast.parse(source)
    doomed = _doomed(tree.body, (), targets)
    lines = source.splitlines(keepends=True)
    removals = _removals(tree, doomed)
    for start, end, live_next in removals:
        first, last = start - 1, end
        if live_next:
            while last < len(lines) and not lines[last].strip():
                last += 1
        else:
            while first > 0 and not lines[first - 1].strip():
                first -= 1
        del lines[first:last]
    return "".join(lines), len(removals)


def _is_empty_file(source: str) -> bool:
    """Whether nothing left in `source` holds a test (helpers, fixtures and helper-only classes alone do not stay)."""
    return not any(_holds_test(n) for n in ast.parse(source).body)


def _module_parts(root: Path, path: Path) -> tuple[list[str], list[str]]:
    """`(module, package)` dotted parts of `path` under `root`; an `__init__.py` is its own package."""
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts[-1] == "__init__":
        return parts[:-1], parts[:-1]
    return parts, parts[:-1]


def _imported_modules(tree: ast.Module, package: list[str]) -> set[str]:
    """Every dotted module an import in `tree` may load, relative imports resolved against `package`."""
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            keep = len(package) - node.level + 1
            if node.level and keep <= 0:
                continue
            base = package[:keep] if node.level else []
            stem = ".".join([*base, *([node.module] if node.module else [])])
            if stem:
                out.add(stem)
            out.update(f"{stem}.{alias.name}" if stem else alias.name for alias in node.names)
    return out


def importers_of(root: Path, path: Path) -> list[str]:
    """The `tests/` Python files under `root`, other than `path`, that import `path`'s module, as posix paths."""
    target = ".".join(_module_parts(root, path)[0])
    readers: list[str] = []
    for other in sorted((root / "tests").rglob("*.py")):
        if other.resolve() == path.resolve():
            continue
        try:
            tree = ast.parse(other.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        if target in _imported_modules(tree, _module_parts(root, other)[1]):
            readers.append(other.relative_to(root).as_posix())
    return readers


def _slug(module: str) -> str:
    return module.removesuffix(".py").replace("/", "-").strip("()")


def _fix_imports(root: Path, files: list[Path]) -> None:
    if files:
        cmd = ["uv", "run", "--directory", str(root), "ruff", "check", "--fix", "--select", "F401", "-q"]
        subprocess.run([*cmd, *map(str, files)], check=False)


def cmd_apply(args: argparse.Namespace) -> int:
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    entry = plan["modules"].get(args.module)
    if entry is None:
        print(f"ERROR: module {args.module} is not in the plan", file=sys.stderr)
        return 2
    root: Path = args.root
    by_file: dict[str, set[tuple[str, ...]]] = {}
    for func in entry["delete"]:
        file, *qualname = func.split("::")
        by_file.setdefault(file, set()).add(tuple(qualname))
    touched: list[Path] = []
    helpers: list[str] = []
    for file, targets in sorted(by_file.items()):
        path = root / file
        if not path.is_file():
            continue
        text, removed = remove_functions(path.read_text(encoding="utf-8"), targets)
        if not removed:
            continue
        if _is_empty_file(text):
            readers = importers_of(root, path)
            if not readers:
                path.unlink()
                continue
            helpers.append(f"helper module {file} (imported by {', '.join(readers)})")
        path.write_text(text, encoding="utf-8")
        touched.append(path)
    if not args.no_fix_imports:
        _fix_imports(root, touched)
    record = {
        "module": args.module,
        "deleted": entry["delete_ids"],
        "kept": [{"function": k["function"], "reason": k["reason"], "u_prime": k["u_prime"]} for k in entry["keep"]],
        "killed_before": entry["killed_before"],
    }
    out = root / _RESET_DIR / f"{_slug(args.module)}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    kept = "".join(f"; kept {h}" for h in helpers)
    print(f"apply {args.module}: {len(entry['delete'])} functions, record {out}{kept}")
    return 0


# --- prune ------------------------------------------------------------------------------------


def prune_helpers(root: Path) -> list[tuple[int, str]]:
    """Delete every `tests/**/test_*.py` file under `root` that holds no test and that no other `tests/` file
    imports, round by round until a round deletes nothing; `(round, posix path)` per deleted file.

    Each round judges every file against the tree the round starts from, so a helper file whose only
    importer is itself deleted goes in the next round. Raises `ValueError` naming a file that does not parse.
    """
    deleted: list[tuple[int, str]] = []
    round_no = 0
    while True:
        round_no += 1
        orphans: list[Path] = []
        for path in sorted((root / "tests").rglob("test_*.py")):
            try:
                empty = _is_empty_file(path.read_text(encoding="utf-8"))
            except (SyntaxError, UnicodeDecodeError) as exc:
                raise ValueError(f"cannot parse {path.relative_to(root).as_posix()}: {exc}") from exc
            if empty and not importers_of(root, path):
                orphans.append(path)
        if not orphans:
            break
        for path in orphans:
            path.unlink()
            deleted.append((round_no, path.relative_to(root).as_posix()))
    return deleted


def cmd_prune(args: argparse.Namespace) -> int:
    try:
        deleted = prune_helpers(args.root)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    for round_no, rel in deleted:
        print(f"prune round {round_no}: deleted {rel}")
    print(f"prune: {len(deleted)} helpers-only files deleted")
    return 0


# --- check ------------------------------------------------------------------------------------


def _check_module(plan: dict[str, Any], module: str, after_paths: list[Path]) -> int:
    entry = plan["modules"].get(module)
    if entry is None:
        print(f"ERROR: module {module} is not in the plan", file=sys.stderr)
        return 2
    after = merge_reports(after_paths).get(module)
    if after is None:
        print(f"ERROR: the after report has no probed entry for {module}", file=sys.stderr)
        return 2
    before = [canon_key(module, k) for k in entry["killed_before"]]
    missing = [k for k in before if k not in after["mutants"]]
    if missing:
        names = "; ".join(missing)
        print(f"ERROR: the after report lacks {len(missing)} mutant(s) of {module}: {names}", file=sys.stderr)
        return 2
    surviving = [k for k in before if not _killed(after, k)]
    print(json.dumps({"module": module, "newly_surviving": surviving}))
    return 1 if surviving else 0


def cmd_check(args: argparse.Namespace) -> int:
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    modules = [args.module] if args.module else plan.get("check_modules", [])
    try:
        codes = [_check_module(plan, m, _paths(args.after)) for m in modules]
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2 if 2 in codes else int(1 in codes)


# --- rates ------------------------------------------------------------------------------------

_RATES_HEADER = (
    "Rows: every module of the plan's `check_modules`, sorted.",
    "Before: the before report's kill rate per tier, killed of planted (`-` when the tier planted none).",
    "Unit and integration after: of the mutants a tier planted before, those the merged after reports kill "
    "on that tier, whatever that tier's verdict before, over the tier's planted count before.",
    "A planted mutant the merged after reports do not hold counts as surviving after on every tier.",
    "Behave: the before report's behave rate, unchanged by the cut, since the behave inputs did not change.",
    "Any after: the planted mutants killed on any tier of the merged after reports, or by behave before, "
    "of every planted mutant.",
)
_RATES_COLUMNS = (
    "module",
    "sampled",
    "unit before",
    "unit after",
    "integration before",
    "integration after",
    "behave",
    "any before",
    "any after",
)


def rates_row(module: str, raw: dict[str, Any], before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """One table row for `module`: `raw` is its before report entry, `before` and `after` its merged entries.

    A tier's after count covers only the mutants that tier planted before; one of them counts killed after
    when the after entry holds it and that tier killed it there, whatever that tier's verdict before; a
    mutant the after entry lacks counts as surviving.
    """
    tiers_of = {canon_key(module, key_dict(r)): r["tiers"] for r in _planted(raw["mutants"])}
    planted = list(tiers_of)
    measured = [k for k in planted if k in after["mutants"]]
    rate = raw["kill_rate"]
    none = {"killed": 0, "planted": 0}
    cells = [module, str(raw.get("sampled", len(raw["mutants"])))]
    for tier in _TIERS:
        before_rate = rate.get(tier, none)
        killed = sum(_killed(after, k, tier) for k in measured if tier in tiers_of[k])
        cells += [_rate(before_rate), _rate({"killed": killed, "planted": before_rate["planted"]})]
    behave = {k for k in planted if _killed(before, k, "behave")}
    any_after = len({k for k in measured if _killed(after, k)} | behave)
    cells += [_rate(rate.get("behave", none)), _rate(rate["any"]), _rate({**rate["any"], "killed": any_after})]
    return cells


def cmd_rates(args: argparse.Namespace) -> int:
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    raw = json.loads(args.before.read_text(encoding="utf-8")).get("modules", {})
    try:
        before, after = merge_reports([args.before]), merge_reports(_paths(args.after))
        rows: list[list[str]] = []
        for module in sorted(plan["check_modules"]):
            for name, merged in (("before", before), ("after", after)):
                if module not in merged:
                    raise ValueError(f"the {name} reports have no probed entry for {module}")
            rows.append(rates_row(module, raw[module], before[module], after[module]))
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    lines = [*_RATES_HEADER, "", f"| {' | '.join(_RATES_COLUMNS)} |", f"|{'---|' * len(_RATES_COLUMNS)}"]
    lines += [f"| {' | '.join(row)} |" for row in rows]
    args.out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"rates: {len(rows)} modules, table {args.out}")
    return 0


# --- attribution ------------------------------------------------------------------------------


_MISS_VERDICTS = ("survived", "uncovered")


def _behave_runs(merged: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """`{key: behave run}` over merged reports (`merge_reports`)."""
    return {
        key: tiers["behave"] for entry in merged.values() for key, tiers in entry["runs"].items() if "behave" in tiers
    }


def behave_rows(u_prime: list[str], by_tree: list[tuple[str, dict[str, dict[str, Any]]]]) -> list[dict[str, Any]]:
    """One row per key of `u_prime`, in order: its behave run (`verdict`, `ran`, `covering`) and the tree it
    ran on, or `pending` with nulls when no top-up report holds one.

    `by_tree` is `(tree, merged reports)` per tree, the default tree first. A key the default tree's reports
    hold takes their run; any other key takes the highest `_run_rank` run over the other trees (the earlier
    tree on a tie), named with that run's tree.
    """
    (head_tree, head), *rest = [(tree, _behave_runs(merged)) for tree, merged in by_tree]
    rows: list[dict[str, Any]] = []
    for key in u_prime:
        best: tuple[str, dict[str, Any]] | None = (head_tree, head[key]) if key in head else None
        for tree, runs in rest if best is None else ():
            run = runs.get(key)
            if run is not None and (best is None or _run_rank(run) > _run_rank(best[1])):
                best = (tree, run)
        if best is None:
            rows.append({"key": key, "verdict": "pending", "ran": None, "covering": None, "tree": None})
        else:
            rows.append({"key": key, **best[1], "tree": best[0]})
    return rows


def attribution(
    plan: dict[str, Any],
    extras: list[dict[str, Any]],
    by_tree: list[tuple[str, dict[str, dict[str, Any]]]] | None = None,
) -> list[dict[str, Any]]:
    """One record per kept function of `plan`, sorted by function: its group, reason, U' keys, and the kills
    the `extras` reports record for any of its ids (deduplicated, sorted). With the merged top-up reports per
    tree (`by_tree`, the default tree first), each record also carries `behave`, its U' keys' rows
    (`behave_rows`)."""
    recorded: dict[str, list[dict[str, Any]]] = {}
    for report in extras:
        for test_id, entry in report.get("tests", {}).items():
            recorded.setdefault(test_id, []).extend(entry.get("kills", []))
    records: list[dict[str, Any]] = []
    for module, entry in plan["modules"].items():
        for keep in entry["keep"]:
            kills = {json.dumps(k, sort_keys=True): k for i in keep["ids"] for k in recorded.get(i, [])}
            record = {
                "function": keep["function"],
                "module": module,
                "reason": keep["reason"],
                "u_prime": keep["u_prime"],
                "kills": [kills[k] for k in sorted(kills)],
            }
            if by_tree is not None:
                record["behave"] = behave_rows(keep["u_prime"], by_tree)
            records.append(record)
    return sorted(records, key=lambda r: r["function"])


def behave_tally(records: list[dict[str, Any]], default_tree: str) -> str:
    """The cover records' behave tally: with a recorded miss (any row survived or uncovered, on any tree),
    else with a pending row, else every row killed (`_KILL_VERDICTS`) on `default_tree`, else every row
    killed with one on another tree (no deletion credit)."""
    miss = pending = caught = elsewhere = 0
    for record in records:
        rows = record.get("behave", []) if record["reason"] == "cover" else []
        verdicts = [row["verdict"] for row in rows]
        if any(v in _MISS_VERDICTS for v in verdicts):
            miss += 1
        elif "pending" in verdicts:
            pending += 1
        elif rows and all(v in _KILL_VERDICTS for v in verdicts):
            if all(row["tree"] == default_tree for row in rows):
                caught += 1
            else:
                elsewhere += 1
    return (
        f"cover behave: {miss} with a recorded miss, {pending} pending, {caught} every key caught, "
        f"{elsewhere} caught with a row on another tree"
    )


def resolve_tree(rev: str, flag: str = "--tree") -> str:
    """`rev` as `git rev-parse --short` names it in this repo; raises `ValueError` naming `flag` when git
    cannot resolve it."""
    cmd = ["git", "rev-parse", "--verify", "--short", "--end-of-options", rev]
    done = subprocess.run(cmd, cwd=Path(__file__).resolve().parent, capture_output=True, text=True, check=False)
    if done.returncode != 0 or not done.stdout.strip():
        raise ValueError(f"cannot resolve {flag} {rev}: {done.stderr.strip() or 'no revision'}")
    return done.stdout.strip()


def topup_by_tree(topup: str, default_rev: str, report_trees: list[str]) -> list[tuple[str, dict[str, Any]]]:
    """`(tree, merged reports)` per tree the `topup` reports ran on, the default tree first, then the other
    trees in the order their first report is listed.

    `report_trees` are `PATH=REV` overrides of single reports (PATH as given in `topup`); every other report
    ran on `default_rev`. Raises `ValueError` on a malformed override, a PATH that is not a top-up report, or
    an unresolvable revision.
    """
    paths = [p for p in topup.split(",") if p]
    default = resolve_tree(default_rev)
    tree_of: dict[str, str] = {}
    for spec in report_trees:
        path, sep, rev = spec.rpartition("=")
        if not sep or not path or not rev:
            raise ValueError(f"--report-tree {spec} is not PATH=REV")
        if path not in paths:
            raise ValueError(f"--report-tree {path} is not a --topup report")
        tree_of[path] = resolve_tree(rev, "--report-tree")
    trees = list(dict.fromkeys([default, *(tree_of.get(p, default) for p in paths)]))
    return [(t, merge_reports([Path(p) for p in paths if tree_of.get(p, default) == t])) for t in trees]


def cmd_attribution(args: argparse.Namespace) -> int:
    try:
        if args.report_tree and not args.topup:
            raise ValueError("--report-tree needs --topup")
        if args.topup and not args.tree:
            raise ValueError("--topup needs --tree, the git revision the top-up reports ran on")
        by_tree = topup_by_tree(args.topup, args.tree, args.report_tree) if args.topup else None
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    extras = [json.loads(p.read_text(encoding="utf-8")) for p in _paths(args.extra or "")]
    records = attribution(plan, extras, by_tree)
    args.out.write_text(json.dumps(records, indent=1) + "\n", encoding="utf-8")
    reasons = [r["reason"] for r in records]
    by_reason = ", ".join(f"{r} {reasons.count(r)}" for r in sorted(set(reasons)))
    with_kills = sum(bool(r["kills"]) for r in records)
    tally = f"; {behave_tally(records, by_tree[0][0])}" if by_tree is not None else ""
    print(f"attribution: {len(records)} kept functions ({by_reason}), {with_kills} with recorded kills{tally}")
    return 0


# --- cli --------------------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    plan = sub.add_parser("plan", help="decide which unit and integration tests the reset keeps, and why")
    plan.add_argument("--ui", required=True, help="comma-separated unit+integration proof reports")
    plan.add_argument("--test-map", required=True, type=Path)
    plan.add_argument("--topup", help="comma-separated behave proof reports over the U' mutants")
    plan.add_argument("--out", required=True, type=Path)
    plan.add_argument("--root", type=Path, default=Path.cwd(), help="the repo whose test files are read")
    plan.set_defaults(func=cmd_plan)
    apply = sub.add_parser("apply", help="remove one module group's delete list and write its record")
    apply.add_argument("--plan", required=True, type=Path)
    apply.add_argument("--module", required=True)
    apply.add_argument("--root", type=Path, default=Path.cwd())
    apply.add_argument("--no-fix-imports", action="store_true", help="skip `ruff --fix --select F401`")
    apply.set_defaults(func=cmd_apply)
    check = sub.add_parser("check", help="list the killed-before mutants an after report no longer kills")
    check.add_argument("--plan", required=True, type=Path)
    check.add_argument("--after", required=True, help="comma-separated after reports, behave top-up reports included")
    check.add_argument("--module", help="one module; default: every module of the plan's check_modules")
    check.set_defaults(func=cmd_check)
    prune = sub.add_parser("prune", help="delete the test files left with only helpers that no test file imports")
    prune.add_argument("--root", type=Path, default=Path.cwd())
    prune.set_defaults(func=cmd_prune)
    rates = sub.add_parser("rates", help="per check module, the kill rates before and after the cut")
    rates.add_argument("--plan", required=True, type=Path)
    rates.add_argument("--before", required=True, type=Path, help="the proof report the plan was cut from")
    rates.add_argument("--after", required=True, help="comma-separated after reports, behave top-up reports included")
    rates.add_argument("--out", required=True, type=Path, help="the markdown table to write")
    rates.set_defaults(func=cmd_rates)
    attrib = sub.add_parser("attribution", help="per kept function, its keep reason and recorded kills")
    attrib.add_argument("--plan", required=True, type=Path)
    attrib.add_argument("--extra", help="comma-separated proof reports whose per-test kills to attach")
    attrib.add_argument("--topup", help="comma-separated behave proof reports over the U' mutants")
    attrib.add_argument("--tree", help="the git revision the --topup reports ran on (required with --topup)")
    attrib.add_argument(
        "--report-tree",
        action="append",
        default=[],
        metavar="PATH=REV",
        help="the git revision one --topup report (PATH as given there) ran on instead of --tree; repeatable",
    )
    attrib.add_argument("--out", required=True, type=Path, help="the JSON list to write")
    attrib.set_defaults(func=cmd_attribution)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
