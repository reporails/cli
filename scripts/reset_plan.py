#!/usr/bin/env python3
"""Decide which unit tests a reset keeps or deletes, apply it, and prove no kill was lost.

    uv run python scripts/reset_plan.py plan --ui <report>[,<report>...] --test-map <map.json> \\
        [--topup <behave report>[,...]] --out plan.json
    uv run python scripts/reset_plan.py apply --plan plan.json --module <rel path> [--root <repo>] [--no-fix-imports]
    uv run python scripts/reset_plan.py check --plan plan.json --after <report>[,...] --module <rel path>

`plan` merges the `proof_report.py` reports (union of modules and of kill lists), owns every `tests/unit/`
test to the reset module where it runs the most mapped lines (the pytest map of `test_coverage_map.py`),
and per module computes:

  U'            the mutants killed by a unit test and by no integration test (with `--topup`, also by no
                behave scenario of the top-up report);
  keep cover    a greedy cover of every U' mutant (most uncovered U' mutants first, then the tests owned
                by the mutant's own module, then lexical order); a U' mutant a test outside the reset
                modules also kills needs no cover; a mutant only a unit run's timeout killed keeps every
                unit test that ran on it;
  delete        every other owned unit test: proven-redundant, unproven, not reached, capped, baseline red;
  killed_before every mutant key any credited tier killed, a timeout counting as a kill;
  capped_survivors  the count and keys of the surviving mutants some tier ran under a covering cap (a
                killer may sit among the tests the cap left unrun); the summary line prints the total.

The unit of deletion is a test function: a parametrized id `f[...]` belongs to function `f`, and a function
is kept when any of its ids is kept. `apply` removes a module's delete list through the AST (decorators
included, an emptied class or file goes too), fixes the imports of the touched files and writes
`tests/proof/reset/<module-slug>.json`. `check` lists the killed-before mutants the after reports no
longer kill and exits 1 when there are any, 2 when the after reports lack the module or one of the mutants.

This script runs no mutation and no test.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import subprocess
import sys
from functools import partial
from pathlib import Path
from types import ModuleType
from typing import Any

SRC_PREFIX = "src/reporails_cli"
_UNIT = "tests/unit/"
_RESET_DIR = Path("tests/proof/reset")
_NON_CALLABLE = (ast.Import, ast.ImportFrom, ast.Assign, ast.AnnAssign)


def _load_sibling(name: str) -> ModuleType:
    """A script that sits beside this one, loaded by path (the scripts folder is not a package)."""
    loaded = sys.modules.get(name)
    if loaded is not None:
        return loaded
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().with_name(f"{name}.py"))
    if spec is None or spec.loader is None:
        raise ImportError(name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


proof_report = _load_sibling("proof_report")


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
    """`{module: {"kill_rate", "mutants", "hung", "capped", "raw"}}` over the reports.

    `mutants` is `{key: {tier: set of killing test ids}}`; `hung` is `{key: {tier: set of the ids that ran,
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
                module, {"kill_rate": entry.get("kill_rate", {}), "mutants": {}, "hung": {}, "capped": set(), "raw": {}}
            )
            for record in entry["mutants"]:
                key = canon_key(module, key_dict(record))
                slot["raw"][key] = key_dict(record)
                kills = slot["mutants"].setdefault(key, {})
                for tier, ids in record.get("killed_by", {}).items():
                    kills.setdefault(tier, set()).update(ids)
                for tier, result in record.get("tiers", {}).items():
                    if result.get("verdict") == "hang":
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


def _own_tests(test_map: Path, modules: list[str]) -> tuple[dict[str, str], dict[str, list[str]]]:
    """`({function: owner module}, {function: node ids})` for the unit tests the map names under `modules`."""
    cover = proof_report.read_cover(test_map, [f"{SRC_PREFIX}/{m}" for m in modules])
    lines: dict[str, dict[str, int]] = {}
    ids: dict[str, set[str]] = {}
    for module in modules:
        for per_line in cover[f"{SRC_PREFIX}/{module}"].values():
            for test_id in per_line:
                if not test_id.startswith(_UNIT):
                    continue
                func = function_id(test_id)
                counts = lines.setdefault(func, {})
                counts[module] = counts.get(module, 0) + 1
                ids.setdefault(func, set()).add(test_id)
    owner = {f: min(c, key=lambda m: (-c[m], m)) for f, c in lines.items()}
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
    key_module: dict[str, str] = {}
    u_prime: dict[str, list[str]] = {m: [] for m in reports}
    killers: dict[str, set[str]] = {}
    hung_keep: dict[str, set[str]] = {}
    for module, entry in reports.items():
        for key, kills in entry["mutants"].items():
            key_module[key] = module
            hung = entry["hung"].get(key, {})
            unit = {t for t in kills.get("unit", ()) if t.startswith(_UNIT)}
            others = any(v for tier, v in kills.items() if tier != "unit") or any(t != "unit" for t in hung)
            if others or key in behave_killed:
                continue
            if unit:
                u_prime[module].append(key)
                killers[key] = {function_id(t) for t in unit}
            elif "unit" in hung:
                ran = hung["unit"]
                if ran is None:
                    raise ValueError(f"a unit run timed out on {key} and its report does not record the ids that ran")
                hung_keep[key] = {function_id(t) for t in ran if t.startswith(_UNIT)}
    # a U' mutant a test outside the reset modules also kills is covered by that test, which stays
    needs = {k: v if all(f in owner for f in v) else set() for k, v in killers.items()}
    kept = set(_greedy_cover(needs, key_module, owner))
    kept |= {f for funcs in hung_keep.values() for f in funcs if f in owner}
    modules: dict[str, Any] = {}
    for module, entry in sorted(reports.items()):
        mine = sorted(f for f, o in owner.items() if o == module)
        deleted = [f for f in mine if f not in kept]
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
                }
                for f in mine
                if f in kept
            ],
            "delete": deleted,
            "delete_ids": [i for f in deleted for i in ids[f]],
            "killed_before": [entry["raw"][k] for k in sorted(entry["mutants"]) if _killed(entry, k)],
            "capped_survivors": {"count": len(capped), "keys": [entry["raw"][k] for k in capped]},
        }
    return {"modules": modules, "owners": dict(sorted(owner.items()))}


def cmd_plan(args: argparse.Namespace) -> int:
    reports = merge_reports(_paths(args.ui))
    skipped: list[str] = []
    for path in _paths(args.ui):
        skipped += [m for m in json.loads(path.read_text(encoding="utf-8")).get("modules", {}) if m not in reports]
    owner, ids = _own_tests(args.test_map, sorted(reports))
    behave_killed: set[str] = set()
    if args.topup:
        for entry in merge_reports(_paths(args.topup)).values():
            hung = entry["hung"]
            behave_killed |= {k for k, v in entry["mutants"].items() if v.get("behave") or "behave" in hung.get(k, {})}
    try:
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
    print(
        f"plan: {len(plan['modules'])} modules, keep {kept} functions, delete {gone}, skipped {len(skipped)}, "
        f"{capped} capped survivors (a killer may sit among the tests the cap left unrun)"
    )
    return 0


# --- apply ------------------------------------------------------------------------------------


def _is_docstring(node: ast.stmt) -> bool:
    return isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)


def _doomed(body: list[ast.stmt], path: tuple[str, ...], targets: set[tuple[str, ...]]) -> list[ast.stmt]:
    """The statements of `body` to remove: targeted functions, and classes left with nothing but a docstring."""
    doomed: list[ast.stmt] = []
    for node in body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            if (*path, node.name) in targets:
                doomed.append(node)
        elif isinstance(node, ast.ClassDef):
            inner = _doomed(node.body, (*path, node.name), targets)
            if inner and all(n in inner or _is_docstring(n) for n in node.body):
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
    return all(isinstance(n, _NON_CALLABLE) or _is_docstring(n) for n in ast.parse(source).body)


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


def cmd_check(args: argparse.Namespace) -> int:
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    entry = plan["modules"].get(args.module)
    if entry is None:
        print(f"ERROR: module {args.module} is not in the plan", file=sys.stderr)
        return 2
    after = merge_reports(_paths(args.after)).get(args.module)
    if after is None:
        print(f"ERROR: the after report has no probed entry for {args.module}", file=sys.stderr)
        return 2
    before = [canon_key(args.module, k) for k in entry["killed_before"]]
    missing = [k for k in before if k not in after["mutants"]]
    if missing:
        names = "; ".join(missing)
        print(f"ERROR: the after report lacks {len(missing)} mutant(s) of {args.module}: {names}", file=sys.stderr)
        return 2
    surviving = [k for k in before if not _killed(after, k)]
    print(json.dumps({"module": args.module, "newly_surviving": surviving}))
    return 1 if surviving else 0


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
    check.add_argument("--module", required=True)
    check.set_defaults(func=cmd_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
