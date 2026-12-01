#!/usr/bin/env python3
"""Floor against test bodies that cannot fail, over `tests/**/*.py`.

Four AST rules (a "test body" is a `test_*` function or one decorated with behave
`given` / `when` / `then` / `step`):

- `if-guarded-assert`: an `assert` nested inside an `if`/`elif`/`else` (passes when the branch is skipped).
- `unguarded-all`: `assert all(<comprehension over X>)`, or a `for v in X:` whose body asserts, with no
  earlier assert in the same function that mentions X (an empty X passes vacuously).
- `bare-skip`: a `pytest.skip(...)` call inside a test body (hides a broken prerequisite).
- `contaminated-fixture`: a module/class-level UPPER_CASE string constant holding a relative markdown
  link, in a file whose path does not contain `link` (the link finding satisfies a loose assertion).

Shrink-only baseline `tests/test_quality_baseline.json` maps `<relpath>::<rule>` to a count. A default run
exits 1 when a key is new or a count grew; `--update-baseline` records shrinkage and refuses growth;
`--seed` writes the first baseline from the current tree (one time only).
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
BASELINE_NAME = "test_quality_baseline.json"

BEHAVE_DECORATORS = {"given", "when", "then", "step"}
CONSTANT_NAME = re.compile(r"^_?[A-Z][A-Z0-9_]*$")
RELATIVE_LINK = re.compile(r"\]\((?!https?://|#)[^)\s]+\)")

FuncNode = ast.FunctionDef | ast.AsyncFunctionDef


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
    return node.name.startswith("test_") or any(_decorator_name(d) in BEHAVE_DECORATORS for d in node.decorator_list)


def _has_all_call(node: ast.AST) -> bool:
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "all" for n in ast.walk(node))


def _is_ref(node: ast.AST) -> bool:
    return isinstance(node, (ast.Name, ast.Attribute))


def _mentions(expr: ast.AST, ref: ast.AST) -> bool:
    key = ast.dump(ref)
    return any(ast.dump(n) == key for n in ast.walk(expr) if _is_ref(n))


def _guarded_before(asserts: list[ast.Assert], ref: ast.AST, line: int) -> bool:
    return any(a.lineno < line and not _has_all_call(a.test) and _mentions(a, ref) for a in asserts)


def _if_guarded(func: FuncNode) -> list[tuple[int, str]]:
    found: dict[int, str] = {}
    for node in ast.walk(func):
        if isinstance(node, ast.If):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assert):
                    found[sub.lineno] = "assert inside an if/else branch passes when the branch is skipped"
    return sorted(found.items())


def _all_over_unguarded(node: ast.Assert, asserts: list[ast.Assert]) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for call in (n for n in ast.walk(node.test) if isinstance(n, ast.Call)):
        if not (isinstance(call.func, ast.Name) and call.func.id == "all" and call.args):
            continue
        arg = call.args[0]
        gens = arg.generators if isinstance(arg, (ast.GeneratorExp, ast.ListComp, ast.SetComp)) else []
        found.extend(
            (node.lineno, f"assert all(...) over `{ast.unparse(gen.iter)}` with no earlier non-empty assert")
            for gen in gens
            if _is_ref(gen.iter) and not _guarded_before(asserts, gen.iter, node.lineno)
        )
    return found


def _unguarded_all(func: FuncNode) -> list[tuple[int, str]]:
    asserts = [n for n in ast.walk(func) if isinstance(n, ast.Assert)]
    found: list[tuple[int, str]] = []
    for node in ast.walk(func):
        if isinstance(node, ast.Assert):
            found.extend(_all_over_unguarded(node, asserts))
        elif isinstance(node, ast.For) and _is_ref(node.iter):
            asserts_inside = any(isinstance(n, ast.Assert) for stmt in node.body for n in ast.walk(stmt))
            if asserts_inside and not _guarded_before(asserts, node.iter, node.lineno):
                found.append(
                    (node.lineno, f"assert in a loop over `{ast.unparse(node.iter)}` with no earlier non-empty assert")
                )
    return found


def _bare_skip(func: FuncNode) -> list[tuple[int, str]]:
    return [
        (n.lineno, "pytest.skip inside a test body hides a broken prerequisite")
        for stmt in func.body
        for n in ast.walk(stmt)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "skip"
        and isinstance(n.func.value, ast.Name)
        and n.func.value.id == "pytest"
    ]


def _constants(body: list[ast.stmt]) -> list[ast.Assign | ast.AnnAssign]:
    out: list[ast.Assign | ast.AnnAssign] = []
    for stmt in body:
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            out.append(stmt)
        elif isinstance(stmt, ast.ClassDef):
            out.extend(_constants(stmt.body))
    return out


def _contaminated(tree: ast.Module, rel: str) -> list[tuple[int, str]]:
    if "link" in rel:
        return []
    found: list[tuple[int, str]] = []
    for stmt in _constants(tree.body):
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        value = stmt.value
        if not (names and isinstance(value, ast.Constant) and isinstance(value.value, str)):
            continue
        if any(CONSTANT_NAME.match(n) for n in names) and RELATIVE_LINK.search(value.value):
            found.append((stmt.lineno, f"fixture constant `{names[0]}` carries a relative markdown link"))
    return found


def audit_file(path: Path, root: Path) -> list[Violation]:
    """Return every rule violation in one test file."""
    rel = path.relative_to(root).as_posix()
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (SyntaxError, UnicodeDecodeError):
        return []
    out = [Violation(rel, line, "contaminated-fixture", msg) for line, msg in _contaminated(tree, rel)]
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)) or not _is_test_body(func):
            continue
        for rule, hits in (
            ("if-guarded-assert", _if_guarded(func)),
            ("unguarded-all", _unguarded_all(func)),
            ("bare-skip", _bare_skip(func)),
        ):
            out.extend(Violation(rel, line, rule, msg) for line, msg in hits)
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


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reject test bodies that cannot fail (shrink-only baseline).")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root holding tests/")
    parser.add_argument("--baseline", type=Path, default=None, help=f"baseline file (default tests/{BASELINE_NAME})")
    parser.add_argument("--update-baseline", action="store_true", help="record shrinkage; refuses growth")
    parser.add_argument("--seed", action="store_true", help="one-time: write the first baseline from the current tree")
    args = parser.parse_args(argv)
    root: Path = args.root.resolve()
    baseline: Path = args.baseline or root / "tests" / BASELINE_NAME

    violations = check(root)
    counts = _counts(violations)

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
    if counts != base:
        print("check_test_quality: counts dropped below the baseline; run --update-baseline to lock it in")
        return 0
    print(f"check_test_quality: {len(violations)} baselined violation(s), none new")
    return 0


if __name__ == "__main__":
    sys.exit(main())
