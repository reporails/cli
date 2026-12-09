#!/usr/bin/env python3
"""Floor against test bodies that cannot fail, over `tests/**/*.py`.

AST rules (a "test body" is a `test_*` function or one decorated with behave
`given` / `when` / `then` / `step`, in any case):

- `if-guarded-assert`: an `assert` nested inside an `if`/`elif`/`else` (passes when the branch is skipped),
  or an `assert` over a conditional expression with a constant-true arm. `if bad: raise AssertionError(...)`
  is not reported: its condition always runs, so it fails like `assert not bad`.
- `loop-guarded-assert`: an `assert` under a `while`, or in the `else` of a `for` (may never run).
- `try-guarded-assert`: an `assert` in a `try`'s `except`/`else`/`finally` (an assert in the plain `try:` body is fine).
- `match-guarded-assert`: an `assert` inside a `match` `case`.
- `unguarded-all`: `assert all(<comprehension | map(...) | filter(...) | X>)`, or a `for v in X:` whose body
  asserts, where X is a Name, Attribute, Subscript or Call, with no earlier assert in the same function that
  proves X non-empty (an empty X passes vacuously). Only a truthiness assert of X (`assert X`) or a `len(X)`
  assert (`assert len(X)`, `len(X) > 0`, `len(X) >= 1`, `len(X) == 3`, ...) proves non-empty; `assert X is not None`
  does not. A Call result cannot be proven, so a Call target is always reported: bind it to a name and assert
  that. Non-empty literal tuples/lists/sets, `range(<constants>)`, and iterables built from a loop variable
  (`for g in f.items`, which no earlier assert can name) are exempt.
- `bare-skip`: a skip call inside a test body (hides a broken prerequisite): `pytest.skip` /
  `pytest.importorskip` / `pytest.xfail` through `pytest`, any `import pytest as <alias>`,
  `from pytest import <name> [as <alias>]` or a name assigned one of those (`skip = pytest.skip`);
  a unittest `self.skipTest(...)`. A behave `scenario.skip(...)` is not reported: behave has no skip marker,
  so a step skips loudly with a banner reason.
- `contaminated-fixture`: a module/class-level UPPER_CASE string constant holding a relative markdown
  link, in a file whose path does not contain `link` other than as part of `symlink` (the link finding
  satisfies a loose assertion). The
  constant is evaluated statically: literals, other module-level string constants, `+`, `%`, f-strings,
  `.format`, `.join`, `.strip()` family, `textwrap.dedent(...)` and `inspect.cleandoc(...)`; a part that is not
  statically known counts as empty.

Shrink-only baseline `tests/test_quality_baseline.json` maps `<relpath>::<rule>` to a count. A default run
exits 1 when a key is new or a count grew; `--update-baseline` records shrinkage and refuses growth;
`--seed` writes the first baseline from the current tree (one time only);
`--reseed-for-rule-change --reason TEXT` rewrites the baseline from the current tree after a rule was
extended (counts may grow), printing the old and new totals per rule.
"""

from __future__ import annotations

import argparse
import ast
import inspect
import json
import re
import sys
import textwrap
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple, TypeGuard

ROOT = Path(__file__).resolve().parent.parent
BASELINE_NAME = "test_quality_baseline.json"

BEHAVE_DECORATORS = {"given", "when", "then", "step"}
PYTEST_SKIP_FUNCS = {"skip", "importorskip", "xfail"}
LINK_PATH = re.compile(r"(?<!sym)link")
CONSTANT_NAME = re.compile(r"^_?[A-Z][A-Z0-9_]*$")
RELATIVE_LINK = re.compile(r"\]\((?!https?://|#)[^)\s]+\)")

FuncNode = ast.FunctionDef | ast.AsyncFunctionDef
Hit = tuple[int, str, str]
_TRY_NODES = (ast.Try, getattr(ast, "TryStar", ast.Try))
_FOR_NODES = (ast.For, ast.AsyncFor)
_ITERABLE_NODES = (ast.Name, ast.Attribute, ast.Subscript, ast.Call)
_COMPREHENSIONS = (ast.GeneratorExp, ast.ListComp, ast.SetComp)
_FLIPPED = {ast.Gt: ast.Lt, ast.GtE: ast.LtE, ast.Lt: ast.Gt, ast.LtE: ast.GtE, ast.Eq: ast.Eq, ast.NotEq: ast.NotEq}


class Violation(NamedTuple):
    path: str
    line: int
    rule: str
    message: str


def _decorator_name(dec: ast.expr) -> str:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return ""


def _is_test_body(node: ast.AST) -> bool:
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    return node.name.startswith("test_") or any(
        _decorator_name(d).lower() in BEHAVE_DECORATORS for d in node.decorator_list
    )


def _call_name(call: ast.Call) -> str:
    return call.func.id if isinstance(call.func, ast.Name) else ""


# --- branch-guarded asserts -------------------------------------------------------------------------


def _truthy_literal(node: ast.expr) -> bool:
    """A constant, or a non-empty tuple/list/set/dict literal, that is always true."""
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return bool(node.elts)
    return isinstance(node, ast.Dict) and bool(node.keys)


def _constant_arm_assert(node: ast.AST) -> bool:
    """An `assert` whose test is a conditional expression with an always-true arm."""
    if not (isinstance(node, ast.Assert) and isinstance(node.test, ast.IfExp)):
        return False
    return _truthy_literal(node.test.body) or _truthy_literal(node.test.orelse)


def _branch_guarded(func: FuncNode) -> list[Hit]:
    """Asserts under an `if`, loop `else`/`while`, `try` handler/`else`/`finally`, or `match` case."""
    found: dict[int, tuple[str, str]] = {}

    def collect(nodes: Sequence[ast.AST], rule: str, message: str) -> None:
        for top in nodes:
            for sub in ast.walk(top):
                if isinstance(sub, ast.Assert):
                    found.setdefault(sub.lineno, (rule, message))

    for node in ast.walk(func):  # breadth-first: the outermost guard names the line
        if _constant_arm_assert(node):
            msg = "assert over a conditional expression with a constant-true arm passes when that arm is chosen"
            found.setdefault(node.lineno, ("if-guarded-assert", msg))
        elif isinstance(node, ast.If):
            msg = "assert inside an if/else branch passes when the branch is skipped"
            collect([*node.body, *node.orelse], "if-guarded-assert", msg)
        elif isinstance(node, ast.While):
            msg = "assert under a while loop passes when the loop never runs"
            collect([*node.body, *node.orelse], "loop-guarded-assert", msg)
        elif isinstance(node, _FOR_NODES):
            collect(node.orelse, "loop-guarded-assert", "assert in a for-else passes when the else is skipped")
        elif isinstance(node, _TRY_NODES):
            msg = "assert in a try's except/else/finally passes when that branch is skipped"
            collect([*node.handlers, *node.orelse, *node.finalbody], "try-guarded-assert", msg)
        elif isinstance(node, ast.Match):
            collect(node.cases, "match-guarded-assert", "assert inside a match case passes when the case is skipped")
    return [(line, rule, msg) for line, (rule, msg) in sorted(found.items())]


# --- vacuous all() / loops ---------------------------------------------------------------------------


def _len_of(node: ast.AST, key: str) -> bool:
    return (
        isinstance(node, ast.Call)
        and _call_name(node) == "len"
        and len(node.args) == 1
        and ast.dump(node.args[0]) == key
    )


def _int_value(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    return None


def _len_compare_proves(compare: ast.Compare, key: str) -> bool:
    left, op, right = compare.left, type(compare.ops[0]), compare.comparators[0]
    if _len_of(right, key):
        left, right, op = right, left, _FLIPPED.get(op, op)
    if not _len_of(left, key):
        return False
    n = _int_value(right)
    if n is None:
        return False
    return (op is ast.Gt and n >= 0) or (op in (ast.GtE, ast.Eq) and n >= 1) or (op is ast.NotEq and n == 0)


def _equals_nonempty_literal(compare: ast.Compare, key: str) -> bool:
    if not isinstance(compare.ops[0], ast.Eq):
        return False
    sides = (compare.left, compare.comparators[0])
    for this, other in (sides, sides[::-1]):
        if ast.dump(this) == key and isinstance(other, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
            return bool(other.keys if isinstance(other, ast.Dict) else other.elts)
    return False


def _proves_nonempty(test: ast.expr, key: str) -> bool:
    """True when asserting `test` proves the expression dumped as `key` is non-empty."""
    if ast.dump(test) == key or _len_of(test, key):
        return True
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        return any(_proves_nonempty(v, key) for v in test.values)
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        return _len_compare_proves(test, key) or _equals_nonempty_literal(test, key)
    return False


def _guarded_before(asserts: list[ast.Assert], expr: ast.expr, line: int) -> bool:
    if isinstance(expr, ast.Call):
        return False
    key = ast.dump(expr)
    return any(a.lineno < line and _proves_nonempty(a.test, key) for a in asserts)


def _loop_vars(func: FuncNode) -> set[str]:
    targets = [n.target for n in ast.walk(func) if isinstance(n, (*_FOR_NODES, ast.comprehension))]
    return {n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)}


def _is_constant_range(expr: ast.expr) -> bool:
    if not (isinstance(expr, ast.Call) and _call_name(expr) == "range" and expr.args):
        return False
    ints = [_int_value(a) for a in expr.args]
    return None not in ints and len(range(*ints)) > 0  # type: ignore[arg-type]


def _needs_guard(expr: ast.expr, loop_vars: set[str]) -> bool:
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)) and expr.elts:
        return False
    if not isinstance(expr, _ITERABLE_NODES):
        return False
    if any(isinstance(n, ast.Name) and n.id in loop_vars for n in ast.walk(expr)):
        return False
    return not _is_constant_range(expr)


def _all_iterables(arg: ast.expr) -> list[ast.expr]:
    if isinstance(arg, _COMPREHENSIONS):
        return [g.iter for g in arg.generators]
    if isinstance(arg, ast.Call) and _call_name(arg) in ("map", "filter"):
        return list(arg.args[1:])
    return [arg]


def _describe(expr: ast.expr) -> str:
    text = ast.unparse(expr)
    if isinstance(expr, ast.Call):
        return f"call result `{text}` (bind it to a name and assert that non-empty first)"
    return f"`{text}`"


def _all_over_unguarded(node: ast.Assert, asserts: list[ast.Assert], loop_vars: set[str]) -> list[Hit]:
    found: list[Hit] = []
    for call in (n for n in ast.walk(node.test) if isinstance(n, ast.Call)):
        if _call_name(call) != "all" or not call.args:
            continue
        found.extend(
            (node.lineno, "unguarded-all", f"assert all(...) over {_describe(it)} with no earlier non-empty assert")
            for it in _all_iterables(call.args[0])
            if _needs_guard(it, loop_vars) and not _guarded_before(asserts, it, node.lineno)
        )
    return found


def _unguarded_all(func: FuncNode) -> list[Hit]:
    asserts = [n for n in ast.walk(func) if isinstance(n, ast.Assert)]
    loop_vars = _loop_vars(func)
    found: list[Hit] = []
    for node in ast.walk(func):
        if isinstance(node, ast.Assert):
            found.extend(_all_over_unguarded(node, asserts, loop_vars))
        elif isinstance(node, _FOR_NODES) and _needs_guard(node.iter, loop_vars):
            asserts_inside = any(isinstance(n, ast.Assert) for stmt in node.body for n in ast.walk(stmt))
            if asserts_inside and not _guarded_before(asserts, node.iter, node.lineno):
                msg = f"assert in a loop over {_describe(node.iter)} with no earlier non-empty assert"
                found.append((node.lineno, "unguarded-all", msg))
    return found


# --- bare skip ----------------------------------------------------------------------------------------


def _is_pytest_skip_ref(node: ast.expr, modules: set[str], skips: set[str]) -> bool:
    """`pytest.skip` / `.importorskip` / `.xfail` through any module alias, or a name bound to one."""
    if isinstance(node, ast.Name):
        return node.id in skips
    return (
        isinstance(node, ast.Attribute)
        and node.attr in PYTEST_SKIP_FUNCS
        and isinstance(node.value, ast.Name)
        and node.value.id in modules
    )


def _pytest_names(tree: ast.Module) -> tuple[set[str], set[str]]:
    """Return (names bound to the pytest module, names bound to a pytest skip/importorskip/xfail function)."""
    modules, skips = {"pytest"}, set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.asname or a.name for a in node.names if a.name == "pytest")
        elif isinstance(node, ast.ImportFrom) and node.module == "pytest":
            skips.update(a.asname or a.name for a in node.names if a.name in PYTEST_SKIP_FUNCS)
    aliases = [n for n in ast.walk(tree) if isinstance(n, ast.Assign)]
    grew = True
    while grew:  # `skip = pytest.skip`, then `bail = skip`, ...
        before = len(skips)
        for node in aliases:
            if _is_pytest_skip_ref(node.value, modules, skips):
                skips.update(t.id for t in node.targets if isinstance(t, ast.Name))
        grew = len(skips) > before
    return modules, skips


def _is_skip_call(n: ast.AST, modules: set[str], skips: set[str]) -> TypeGuard[ast.Call]:
    """A pytest skip/importorskip/xfail call or a unittest `skipTest` call."""
    if not isinstance(n, ast.Call):
        return False
    func = n.func
    return _is_pytest_skip_ref(func, modules, skips) or (isinstance(func, ast.Attribute) and func.attr == "skipTest")


def _bare_skip(func: FuncNode, modules: set[str], skips: set[str]) -> list[Hit]:
    return [
        (n.lineno, "bare-skip", f"`{ast.unparse(n.func)}(...)` inside a test body hides a broken prerequisite")
        for stmt in func.body
        for n in ast.walk(stmt)
        if _is_skip_call(n, modules, skips)
    ]


# --- contaminated fixtures ----------------------------------------------------------------------------


def _part(node: ast.expr, env: dict[str, str]) -> str:
    return _eval_str(node, env) or ""


def _eval_call(node: ast.Call, env: dict[str, str]) -> str | None:
    func = node.func
    name = func.attr if isinstance(func, ast.Attribute) else _call_name(node)
    if name in ("dedent", "cleandoc") and len(node.args) == 1:
        text = _eval_str(node.args[0], env)
        return None if text is None else (textwrap.dedent(text) if name == "dedent" else inspect.cleandoc(text))
    if not isinstance(func, ast.Attribute):
        return None
    base = _eval_str(func.value, env)
    if base is None:
        return None
    if name in ("strip", "lstrip", "rstrip") and not node.args:
        return getattr(base, name)()
    if name == "join" and len(node.args) == 1 and isinstance(node.args[0], (ast.List, ast.Tuple)):
        return base.join(_part(e, env) for e in node.args[0].elts)
    if name == "format":
        args = [_part(a, env) for a in node.args]
        kwargs = {k.arg: _part(k.value, env) for k in node.keywords if k.arg}
        try:
            return base.format(*args, **kwargs)
        except Exception:  # any unresolvable format call falls back to the template
            return base
    return None


def _eval_str(node: ast.expr, env: dict[str, str]) -> str | None:
    """Statically evaluate a string expression; unknown parts of a composite count as empty."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.JoinedStr):
        return "".join(
            v.value if isinstance(v, ast.Constant) else _part(v.value, env)
            for v in node.values
            if isinstance(v, (ast.Constant, ast.FormattedValue))
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _eval_str(node.left, env), _eval_str(node.right, env)
        return None if left is None and right is None else (left or "") + (right or "")
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        template = _eval_str(node.left, env)
        parts = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        try:
            return None if template is None else template % tuple(_part(p, env) for p in parts)
        except (TypeError, ValueError):
            return template
    if isinstance(node, ast.Call):
        return _eval_call(node, env)
    return None


def _scan_constants(body: list[ast.stmt], env: dict[str, str], out: list[tuple[int, str, str]]) -> None:
    for stmt in body:
        if isinstance(stmt, ast.ClassDef):
            _scan_constants(stmt.body, dict(env), out)
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            names = [t.id for t in targets if isinstance(t, ast.Name)]
            text = _eval_str(stmt.value, env) if names else None
            if text is None:
                continue
            env.update(dict.fromkeys(names, text))
            if any(CONSTANT_NAME.match(n) for n in names) and RELATIVE_LINK.search(text):
                out.append((stmt.lineno, names[0], text))


def _contaminated(tree: ast.Module, rel: str) -> list[tuple[int, str]]:
    if LINK_PATH.search(rel) is not None:
        return []
    found: list[tuple[int, str, str]] = []
    _scan_constants(tree.body, {}, found)
    return [(line, f"fixture constant `{name}` carries a relative markdown link") for line, name, _ in found]


# --- driver -----------------------------------------------------------------------------------------


def audit_file(path: Path, root: Path) -> list[Violation]:
    """Return every rule violation in one test file."""
    rel = path.relative_to(root).as_posix()
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (SyntaxError, UnicodeDecodeError):
        return []
    modules, skips = _pytest_names(tree)
    out = [Violation(rel, line, "contaminated-fixture", msg) for line, msg in _contaminated(tree, rel)]
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)) or not _is_test_body(func):
            continue
        hits = [*_branch_guarded(func), *_unguarded_all(func), *_bare_skip(func, modules, skips)]
        out.extend(Violation(rel, line, rule, msg) for line, rule, msg in hits)
    return sorted(out)


def check(root: Path) -> list[Violation]:
    """Audit every `tests/**/*.py` under `root`."""
    tests = root / "tests"
    files = [p for p in sorted(tests.rglob("*.py")) if "__pycache__" not in p.parts] if tests.is_dir() else []
    return [v for p in files for v in audit_file(p, root)]


def _counts(violations: list[Violation]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for v in violations:
        key = f"{v.path}::{v.rule}"
        counts[key] = counts.get(key, 0) + 1
    return counts


def _load(baseline: Path) -> dict[str, int]:
    if not baseline.is_file():
        return {}
    data = json.loads(baseline.read_text(encoding="utf-8"))
    return {str(k): int(v) for k, v in data.items()}


def _write(baseline: Path, counts: dict[str, int]) -> None:
    baseline.write_text(json.dumps(dict(sorted(counts.items())), indent=2) + "\n", encoding="utf-8")


def _growth(violations: list[Violation], base: dict[str, int]) -> list[Violation]:
    counts = _counts(violations)
    grown = {k for k, n in counts.items() if n > base.get(k, 0)}
    return [v for v in violations if f"{v.path}::{v.rule}" in grown]


def _report(items: list[Violation]) -> None:
    for v in items:
        print(f"{v.path}:{v.line} {v.rule} {v.message}")


def _per_rule(counts: dict[str, int]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for key, n in counts.items():
        rule = key.rsplit("::", 1)[-1]
        totals[rule] = totals.get(rule, 0) + n
    return totals


def _reseed(baseline: Path, counts: dict[str, int], reason: str) -> int:
    old, new = _per_rule(_load(baseline)), _per_rule(counts)
    print(f"check_test_quality: reseed for rule change: {reason}")
    for rule in sorted(set(old) | set(new)):
        print(f"  {rule}: {old.get(rule, 0)} -> {new.get(rule, 0)}")
    print(f"  total: {sum(old.values())} -> {sum(new.values())}")
    _write(baseline, counts)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reject test bodies that cannot fail (shrink-only baseline).")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root holding tests/")
    parser.add_argument("--baseline", type=Path, default=None, help=f"baseline file (default tests/{BASELINE_NAME})")
    parser.add_argument("--update-baseline", action="store_true", help="record shrinkage; refuses growth")
    parser.add_argument("--seed", action="store_true", help="one-time: write the first baseline from the current tree")
    parser.add_argument(
        "--reseed-for-rule-change", action="store_true", help="rewrite the baseline after a rule was extended"
    )
    parser.add_argument("--reason", default="", help="why the baseline is reseeded (required with the reseed flag)")
    args = parser.parse_args(argv)
    root: Path = args.root.resolve()
    baseline: Path = args.baseline or root / "tests" / BASELINE_NAME

    violations = check(root)
    counts = _counts(violations)

    if args.reseed_for_rule_change:
        if not args.reason.strip():
            print("check_test_quality: --reseed-for-rule-change requires --reason")
            return 1
        return _reseed(baseline, counts, args.reason.strip())

    if args.seed:
        if baseline.exists():
            print(f"check_test_quality: {baseline} already exists; --seed is one-time")
            return 1
        _write(baseline, counts)
        print(f"check_test_quality: seeded {len(counts)} baseline key(s) ({len(violations)} violation(s))")
        return 0

    base = _load(baseline)
    grown = _growth(violations, base)
    if grown:
        _report(grown)
        print(f"check_test_quality: {len(grown)} violation(s) in new or grown baseline keys")
        return 1
    if args.update_baseline:
        _write(baseline, counts)
        print(f"check_test_quality: baseline rewritten ({len(counts)} key(s))")
        return 0
    stale = sorted(k for k, n in base.items() if counts.get(k, 0) < n)
    if stale:
        for key in stale:
            print(f"{key}: baseline {base[key]}, current {counts.get(key, 0)}")
        print(f"check_test_quality: {len(stale)} baseline key(s) above the current count; run --update-baseline")
        return 1
    print(f"check_test_quality: {len(violations)} baselined violation(s), none new")
    return 0


if __name__ == "__main__":
    sys.exit(main())
