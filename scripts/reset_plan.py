#!/usr/bin/env python3
"""Decide which unit tests a reset keeps or deletes, apply it, and prove no kill was lost.

    uv run python scripts/reset_plan.py plan --ui <report>[,<report>...] --test-map <map.json> \\
        [--topup <behave report>[,...]] --out plan.json
    uv run python scripts/reset_plan.py apply --plan plan.json --module <rel path> [--root <repo>] [--no-fix-imports]
    uv run python scripts/reset_plan.py check --plan plan.json --after <report>[,...] [--module <rel path>]

`plan` merges the `proof_report.py` reports (union of modules and of kill lists; any number of reports, each
module probed in one of them is a probed module), owns every `tests/unit/` test to the source module where it
runs the most `|run` lines over every source module (the ownership file `<map stem>.owners.json` that
`test_coverage_map.py build` writes beside the map), and per module computes:

  U'            the mutants killed by a unit test and by no integration test (with `--topup`, also by no
                behave scenario of the top-up report);
  keep cover    a greedy cover of every U' mutant (most uncovered U' mutants first, then the tests owned
                by the mutant's own module, then lexical order); a U' mutant a test outside the reset
                modules also kills needs no cover; a mutant only a unit run's timeout killed keeps every
                unit test that ran on it;
  delete        an owned unit test that ran (uncapped) against a sampled mutant of its owner module and whose
                every kill another kept test, integration or behave also makes;
  unmeasured    an owned test no sampled mutant of its owner ran (not reached, not run under a cap, baseline
                red), ran only in a unit run that broke or timed out (`error`, `hang`), or one whose owner no
                report probed: always kept, labelled `kept: unmeasured`;
  killed_before every mutant key any credited tier killed, a timeout counting as a kill;
  capped_survivors  the count and keys of the surviving mutants some tier ran under a covering cap (a
                killer may sit among the tests the cap left unrun); the summary line prints the total.

`check_modules` lists every probed module in which a deleted test killed a mutant (the modules to re-probe, not
only the owners that lost tests). `plan` exits 2 naming the module when a report counts unit tests as run
against a mutant but records no ids for them.

The unit of deletion is a test function: a parametrized id `f[...]` belongs to function `f`, and a function
is kept when any of its ids is kept. `apply` removes a module's delete list through the AST (decorators
included, an emptied class or file goes too), fixes the imports of the touched files and writes
`tests/proof/reset/<module-slug>.json`. `check` lists the killed-before mutants the after reports no
longer kill and exits 1 when there are any, 2 when the after reports lack the module or one of the mutants;
without `--module` it checks every module of the plan's `check_modules`.

This script runs no mutation and no test.
"""

from __future__ import annotations

import argparse
import ast
import json
import subprocess
import sys
from functools import partial
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from proof_report import MEASURED_VERDICTS, SRC_PREFIX, _load_sibling

test_coverage_map = _load_sibling("test_coverage_map")
_UNIT = "tests/unit/"
_RESET_DIR = Path("tests/proof/reset")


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
    """`{module: {"kill_rate", "mutants", "hung", "capped", "raw", "ran"}}` over the reports.

    `mutants` is `{key: {tier: set of killing test ids}}`; `ran` is the set of unit test ids that ran against
    a mutant of the module in a unit run that gave them an outcome (a killer ran too; an `error` or `hang`
    run counts none of its ids); `hung` is `{key: {tier: set of the ids that ran,
    or None when the report does not say}}` for the tiers whose run timed out (a kill no test is named
    for); `capped` holds the keys some report ran under a covering cap. A module that is not `probed` (or
    has no mutant list) is left out. The lists of one mutant that several reports name are unioned.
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
                    "ran": set(),
                },
            )
            for record in entry["mutants"]:
                key = canon_key(module, key_dict(record))
                slot["raw"][key] = key_dict(record)
                kills = slot["mutants"].setdefault(key, {})
                for tier, ids in record.get("killed_by", {}).items():
                    kills.setdefault(tier, set()).update(ids)
                slot["ran"].update(kills.get("unit", ()))
                for tier, result in record.get("tiers", {}).items():
                    verdict = result.get("verdict")
                    if tier == "unit":
                        if result.get("ran") and "ran_ids" not in result:
                            raise ValueError(f"{module}: a report lists unit tests as run but records no ran ids")
                        # a run that broke or timed out cannot say which handed test got an outcome: it measured none
                        if verdict in MEASURED_VERDICTS:
                            slot["ran"].update(result.get("ran_ids") or ())
                    if verdict == "hang":
                        _merge_hang(slot["hung"].setdefault(key, {}), tier, result.get("ran_ids"))
                if record.get("capped"):
                    slot["capped"].add(key)
    return merged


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


def _killed(entry: dict[str, Any], key: str) -> bool:
    """Whether some tier killed `key`: a test failed by name, or a run timed out."""
    return any(entry["mutants"][key].values()) or key in entry["hung"]


def function_id(test_id: str) -> str:
    """The test function a node id belongs to: the id without its parametrize suffix."""
    return test_id.split("[", 1)[0]


# --- plan -------------------------------------------------------------------------------------


def _own_tests(test_map: Path) -> tuple[dict[str, str], dict[str, list[str]]]:
    """`({function: owner module}, {function: node ids})` for the unit tests that run source lines.

    The owner is the source module (any module, probed or not) where the function's ids run the most `|run`
    lines; the counts come from the ownership file beside `test_map`.
    """
    sidecar = test_coverage_map.owners_path(test_map)
    if not sidecar.is_file():
        raise ValueError(
            f"no ownership file {sidecar.name} beside the test map; rebuild the map with test_coverage_map"
        )
    lines: dict[str, dict[str, int]] = {}
    ids: dict[str, set[str]] = {}
    for test_id, per_file in json.loads(sidecar.read_text(encoding="utf-8")).items():
        if not test_id.startswith(_UNIT):
            continue
        func = function_id(test_id)
        counts = lines.setdefault(func, {})
        for rel, n in per_file.items():
            module = rel.removeprefix(f"{SRC_PREFIX}/")
            counts[module] = counts.get(module, 0) + n
        ids.setdefault(func, set()).add(test_id)
    owner = {f: min(c, key=lambda m: (-c[m], m)) for f, c in lines.items() if c}
    return owner, {f: sorted(v) for f, v in ids.items()}


def _greedy_cover(needs: dict[str, set[str]], key_module: dict[str, str], owner: dict[str, str]) -> list[str]:
    """Functions chosen to kill every key in `needs` (`{key: killer functions}`), most uncovered keys first."""
    uncovered = {k for k, killers in needs.items() if killers}

    def _score(func: str, open_keys: frozenset[str]) -> tuple[int, int, str]:
        hit = kills[func] & open_keys
        return (-len(hit), -sum(key_module[k] == owner[func] for k in hit), func)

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


def build_plan(
    reports: dict[str, dict[str, Any]],
    owner: dict[str, str],
    ids: dict[str, list[str]],
    behave_killed: set[str],
) -> dict[str, Any]:
    """The plan over the merged reports, the test owners and the keys a behave top-up killed.

    A mutant only a unit run's timeout killed (no test named by any tier, no other tier timed out, no
    behave top-up kill) keeps every unit test that ran on it, since any of them may be the one that hung.
    Raises `ValueError` naming such a mutant when its report does not record the ids that ran.
    """
    ran: dict[str, set[str]] = {m: {function_id(t) for t in e["ran"]} for m, e in reports.items()}
    # only a test that ran against a sampled mutant of its owner module may be deleted; every other is unmeasured
    candidates = {f for f, o in owner.items() if o in reports and f in ran[o]}
    key_module: dict[str, str] = {}
    u_prime: dict[str, list[str]] = {m: [] for m in reports}
    killers: dict[str, set[str]] = {}
    unit_killers: dict[str, set[str]] = {}
    hung_keep: dict[str, set[str]] = {}
    for module, entry in reports.items():
        for key, kills in entry["mutants"].items():
            key_module[key] = module
            hung = entry["hung"].get(key, {})
            unit = {t for t in kills.get("unit", ()) if t.startswith(_UNIT)}
            unit_killers[key] = {function_id(t) for t in unit}
            others = any(v for tier, v in kills.items() if tier != "unit") or any(t != "unit" for t in hung)
            if others or key in behave_killed:
                continue
            if unit:
                u_prime[module].append(key)
                killers[key] = unit_killers[key]
            elif "unit" in hung:
                ran_ids = hung["unit"]
                if ran_ids is None:
                    raise ValueError(f"a unit run timed out on {key} and its report does not record the ids that ran")
                hung_keep[key] = {function_id(t) for t in ran_ids if t.startswith(_UNIT)}
    # a U' mutant a test outside the candidates also kills is covered by that test, which stays
    needs = {k: v if all(f in candidates for f in v) else set() for k, v in killers.items()}
    kept = set(_greedy_cover(needs, key_module, owner))
    kept |= {f for funcs in hung_keep.values() for f in funcs if f in candidates}
    deleted_all = candidates - kept
    check_modules = sorted({key_module[k] for k, funcs in unit_killers.items() if funcs & deleted_all})
    modules: dict[str, Any] = {}
    for module, entry in sorted(reports.items()):
        mine = sorted(f for f, o in owner.items() if o == module)
        deleted = [f for f in mine if f in deleted_all]
        capped = sorted(k for k in entry["capped"] if not _killed(entry, k))
        modules[module] = {
            "kill_rate": {t: r for t, r in entry["kill_rate"].items() if t in ("unit", "integration")},
            "u_prime": sorted(u_prime[module]),
            "keep": [
                {
                    "function": f,
                    "ids": ids[f],
                    "u_prime": sorted(k for k, v in killers.items() if f in v),
                    "hung": sorted(k for k, v in hung_keep.items() if f in v),
                    **({} if f in candidates else {"label": "kept: unmeasured"}),
                }
                for f in mine
                if f not in deleted_all
            ],
            "delete": deleted,
            "delete_ids": [i for f in deleted for i in ids[f]],
            "killed_before": [entry["raw"][k] for k in sorted(entry["mutants"]) if _killed(entry, k)],
            "capped_survivors": {"count": len(capped), "keys": [entry["raw"][k] for k in capped]},
        }
    probed = {f: o for f, o in sorted(owner.items()) if o in reports}
    return {"modules": modules, "owners": probed, "check_modules": check_modules}


def cmd_plan(args: argparse.Namespace) -> int:
    try:
        reports = merge_reports(_paths(args.ui))
        skipped: list[str] = []
        for path in _paths(args.ui):
            skipped += [m for m in json.loads(path.read_text(encoding="utf-8")).get("modules", {}) if m not in reports]
        owner, ids = _own_tests(args.test_map)
        behave_killed: set[str] = set()
        if args.topup:
            for entry in merge_reports(_paths(args.topup)).values():
                hung = entry["hung"]
                behave_killed |= {
                    k for k, v in entry["mutants"].items() if v.get("behave") or "behave" in hung.get(k, {})
                }
        plan = build_plan(reports, owner, ids, behave_killed)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    plan["skipped"] = sorted(set(skipped))
    plan["topup"] = bool(args.topup)
    args.out.write_text(json.dumps(plan, indent=1) + "\n", encoding="utf-8")
    kept = sum(len(m["keep"]) for m in plan["modules"].values())
    gone = sum(len(m["delete"]) for m in plan["modules"].values())
    capped = sum(m["capped_survivors"]["count"] for m in plan["modules"].values())
    unmeasured = sum(k.get("label") == "kept: unmeasured" for m in plan["modules"].values() for k in m["keep"])
    print(
        f"plan: {len(plan['modules'])} modules, keep {kept} functions ({unmeasured} unmeasured), delete {gone}, "
        f"skipped {len(skipped)}, {capped} capped survivors (a killer may sit among the tests the cap left unrun)"
    )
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


def _slug(module: str) -> str:
    return module.removesuffix(".py").replace("/", "-")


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
    for file, targets in sorted(by_file.items()):
        path = root / file
        if not path.is_file():
            continue
        text, removed = remove_functions(path.read_text(encoding="utf-8"), targets)
        if not removed:
            continue
        if _is_empty_file(text):
            path.unlink()
            continue
        path.write_text(text, encoding="utf-8")
        touched.append(path)
    if not args.no_fix_imports:
        _fix_imports(root, touched)
    record = {
        "module": args.module,
        "deleted": entry["delete_ids"],
        "kept": [{"function": k["function"], "u_prime": k["u_prime"]} for k in entry["keep"]],
        "killed_before": entry["killed_before"],
    }
    out = root / _RESET_DIR / f"{_slug(args.module)}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    print(f"apply {args.module}: {len(entry['delete'])} functions, record {out}")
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


# --- cli --------------------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    plan = sub.add_parser("plan", help="owner the unit tests, compute U' and the keep cover")
    plan.add_argument("--ui", required=True, help="comma-separated unit+integration proof reports")
    plan.add_argument("--test-map", required=True, type=Path)
    plan.add_argument("--topup", help="comma-separated behave proof reports over the U' mutants")
    plan.add_argument("--out", required=True, type=Path)
    plan.set_defaults(func=cmd_plan)
    apply = sub.add_parser("apply", help="remove one module's delete list and write its record")
    apply.add_argument("--plan", required=True, type=Path)
    apply.add_argument("--module", required=True)
    apply.add_argument("--root", type=Path, default=Path.cwd())
    apply.add_argument("--no-fix-imports", action="store_true", help="skip `ruff --fix --select F401`")
    apply.set_defaults(func=cmd_apply)
    check = sub.add_parser("check", help="list the killed-before mutants an after report no longer kills")
    check.add_argument("--plan", required=True, type=Path)
    check.add_argument("--after", required=True, help="comma-separated after reports")
    check.add_argument("--module", help="one module; default: every module of the plan's check_modules")
    check.set_defaults(func=cmd_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
