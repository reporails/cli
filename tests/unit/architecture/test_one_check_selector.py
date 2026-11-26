"""One owner decides which of a rule's checks run: `core/lint/regex/compiler.checks_run`.

Which checks a rule runs, the ones its id names and the ones it carries from the rule it replaces, was once
decided in two places that drifted apart. Two rules, pure `ast`, over `src/reporails_cli/` outside
`core/lint/regex/compiler.py`:

- S1 own-check test: a reference to `is_own_check` or `rule_id_of` (a call, or the function passed or
  stored), by bare name, through an import alias, or as an attribute (`compiler.is_own_check(...)`). Both
  decide, from a check id, which rule a check belongs to. `core/lint/regex/not_evaluated.py`, where
  `rule_id_of` is defined, is not read for S1; a reference sits quiet only inside a function `_ALLOWED`
  names (S2 has the same table).
- S2 filtered iteration: a `for` loop or comprehension over `<expr>.checks` whose filter (a comprehension's
  `if`, or an `if` inside the loop) compares a `.type` with a check type (`deterministic`, `mechanical`,
  `content_query`, `semantic`) or tests a `.id` with `startswith`, `endswith`, `split`, `rsplit`,
  `partition` or `removeprefix`. Reading each of `<rule>.checks` without filtering, and filtering the list
  `checks_run` returned, are fine.

Why: a check a rule carries from its parent must run under the same conditions under `ails check` and
`ails test`. A second selector gives one command a check the other does not run.

`_ALLOWED` names the functions, keyed by file and function with the reason, that read a check id or filter
`.checks` without choosing what a rule runs: two report a check id naming no rule it belongs to (an
authoring error), one sorts every rule's check ids by kind for the finding triage. Each entry must still hold
a site, so a stale one fails.

Known limits: a list bound to a name first (`cs = rule.checks`, then `[c for c in cs if ...]`), a filter
written as `filter(lambda ...)` or inside a helper function, and an id compared through a `str` method not
listed above pass unseen. S2 reads the attribute name `checks`, so a collection under another name passes.

Each scanner takes the source files and their root, so the planted tests below run the same code on tmp files.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from functools import cache
from pathlib import Path

import pytest

pytestmark = pytest.mark.architecture

ROOT = Path(__file__).resolve().parent.parent.parent.parent
SRC = ROOT / "src" / "reporails_cli"
SELECTOR_MODULE = "core/lint/regex/compiler.py"
OWNER_OF_RULE_ID = "core/lint/regex/not_evaluated.py"

_OWN_CHECK_TESTS = {"is_own_check", "rule_id_of"}
_CHECK_TYPES = {"deterministic", "mechanical", "content_query", "semantic"}
_ID_TESTS = {"startswith", "endswith", "split", "rsplit", "partition", "removeprefix"}

# "<path under src/reporails_cli>::<qualified function>" -> why it may read a check id or filter `.checks`
_ALLOWED: dict[str, str] = {
    "core/lint/harness_discovery.py::misnamed_checks": "reports a check id that names no rule above its rule",
    "core/lint/harness_quality.py::_check_prefix_errors": "reports a check id not prefixed with its rule id",
    "core/platform/policy/rule_sets.py::file_level_ids": "sorts every rule's check ids by kind; runs none",
}


@dataclass(frozen=True)
class Violation:
    """One floor violation: the rule and a human line."""

    rule: str
    detail: str


def _rel(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


@cache
def _parse_cached(path: Path, mtime_ns: int) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"))


def _parse(path: Path) -> ast.Module:
    return _parse_cached(path, path.stat().st_mtime_ns)


def _local_names(tree: ast.Module) -> dict[str, str]:
    """Local name -> the own-check test it is bound to, through `from <x> import <name> [as <alias>]`."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            out.update({a.asname or a.name: a.name for a in node.names if a.name in _OWN_CHECK_TESTS})
    return out


def _scanned(sources: list[Path], root: Path) -> list[tuple[Path, str]]:
    """The sources outside the selector module, each with its path under `root`."""
    return [(py, _rel(py, root)) for py in sources if _rel(py, root) != SELECTOR_MODULE]


def _nodes_with_owner(tree: ast.Module) -> list[tuple[ast.AST, str]]:
    """Every node with the dotted chain of its enclosing classes and functions ('' at module level)."""
    out: list[tuple[ast.AST, str]] = []

    def visit(node: ast.AST, chain: tuple[str, ...]) -> None:
        for child in ast.iter_child_nodes(node):
            out.append((child, ".".join(chain)))
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                visit(child, (*chain, child.name))
            else:
                visit(child, chain)

    visit(tree, ())
    return out


def _filters_checks(test: ast.expr) -> bool:
    """Whether a filter expression compares a `.type` with a check type or tests an `.id` with a string method."""
    for node in ast.walk(test):
        if isinstance(node, ast.Compare):
            operands = [node.left, *node.comparators]
            has_type = any(isinstance(o, ast.Attribute) and o.attr == "type" for o in operands)
            has_kind = any(isinstance(o, ast.Constant) and o.value in _CHECK_TYPES for o in operands) or any(
                isinstance(c, (ast.Tuple, ast.Set, ast.List))
                and any(isinstance(e, ast.Constant) and e.value in _CHECK_TYPES for e in c.elts)
                for c in operands
            )
            if has_type and has_kind:
                return True
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _ID_TESTS
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "id"
        ):
            return True
    return False


def _iterates_checks(iterable: ast.expr) -> bool:
    return isinstance(iterable, ast.Attribute) and iterable.attr == "checks"


def _filtered_iteration(node: ast.AST) -> bool:
    """Whether `node` is a loop or comprehension over `<expr>.checks` that filters by a check's type or id."""
    filters: list[ast.expr] = []
    if isinstance(node, ast.For) and _iterates_checks(node.iter):
        filters = [n.test for stmt in node.body for n in ast.walk(stmt) if isinstance(n, ast.If)]
    elif isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
        for gen in node.generators:
            if _iterates_checks(gen.iter):
                filters.extend(gen.ifs)
                filters.extend([] if isinstance(node, ast.DictComp) else [node.elt])
    return any(_filters_checks(f) for f in filters)


def selection_sites(sources: list[Path], root: Path) -> list[tuple[str, str, int, str]]:
    """Every place a check is selected outside the selector module, as `(rule, "<path>::<function>", line, what)`."""
    out: list[tuple[str, str, int, str]] = []
    for py, rel in _scanned(sources, root):
        tree = _parse(py)
        local = _local_names(tree)
        for node, owner in _nodes_with_owner(tree):
            where = f"{rel}::{owner}"
            if _filtered_iteration(node):
                out.append(("S2", where, getattr(node, "lineno", 0), "filters `.checks` itself"))
            if rel == OWNER_OF_RULE_ID:
                continue
            if isinstance(node, ast.Name):
                name = local.get(node.id, node.id if node.id in _OWN_CHECK_TESTS else "")
            elif isinstance(node, ast.Attribute):
                name = node.attr if node.attr in _OWN_CHECK_TESTS else ""
            else:
                continue
            if name:
                out.append(("S1", where, node.lineno, f"reads {name}"))
    return out


def selection_violations(sources: list[Path], root: Path, allowed: dict[str, str]) -> list[Violation]:
    """S1 / S2: a site that selects checks outside the selector module and the allowed functions."""
    return [
        Violation(rule, f"{where.split('::')[0]}:{line} {where.split('::')[1] or '<module>'} {what}")
        for rule, where, line, what in selection_sites(sources, root)
        if where not in allowed
    ]


def stale_allowance_violations(sources: list[Path], root: Path, allowed: dict[str, str]) -> list[Violation]:
    """An allowed function that no longer holds a selection site (or no longer exists)."""
    used = {where for _, where, _, _ in selection_sites(sources, root)}
    return [Violation("S1", f"{key} is allowed but selects no check") for key in sorted(set(allowed) - used)]


def _src_files() -> list[Path]:
    return [p for p in sorted(SRC.rglob("*.py")) if "__pycache__" not in p.parts]


def _format(rule: str, what: str, violations: list[Violation]) -> str:
    lines = [f"{len(violations)} {rule} violation(s): {what}"]
    lines.extend(f"  {v.detail}" for v in violations)
    return "\n".join(lines)


def test_no_own_check_test_outside_the_selector() -> None:
    """S1: src decides which rule a check belongs to through `checks_run` only."""
    found = [v for v in selection_violations(_src_files(), SRC, _ALLOWED) if v.rule == "S1"]
    assert not found, _format("S1", "select through core/lint/regex/compiler.checks_run", found)


def test_every_allowed_authoring_lint_still_reads_a_check_id() -> None:
    """S1: `_ALLOWED` holds no function that stopped reading a check id."""
    found = stale_allowance_violations(_src_files(), SRC, _ALLOWED)
    assert not found, _format("S1", "drop the stale entry", found)


def test_no_filtered_iteration_over_a_rules_checks_outside_the_selector() -> None:
    """S2: src filters a rule's checks through `checks_run` only."""
    found = [v for v in selection_violations(_src_files(), SRC, _ALLOWED) if v.rule == "S2"]
    assert not found, _format("S2", "select through core/lint/regex/compiler.checks_run", found)


# ---- planted cases -------------------------------------------------------------------------


def _plant(tmp_path: Path, files: dict[str, str]) -> list[Path]:
    paths = []
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        paths.append(path)
    return paths


def _details(found: list[Violation]) -> list[str]:
    return [v.detail for v in found]


def test_s1_is_own_check_call_fires(tmp_path: Path) -> None:
    """A call of `is_own_check` in an unlisted function is flagged with its site and function."""
    sources = _plant(
        tmp_path,
        {
            "mod.py": "from pkg.compiler import is_own_check\n"
            "def pick(rule):\n    return [c for c in rule.x if is_own_check(rule.id, c.id)]\n"
        },
    )
    assert _details(selection_violations(sources, tmp_path, {})) == ["mod.py:3 pick reads is_own_check"]


def test_s1_aliased_and_attribute_forms_fire(tmp_path: Path) -> None:
    """An import alias and a module attribute do not hide `is_own_check` or `rule_id_of`."""
    sources = _plant(
        tmp_path,
        {
            "mod.py": "from pkg.compiler import is_own_check as own\nfrom pkg import not_evaluated\n"
            "def pick(c):\n    own('A', c)\n    return not_evaluated.rule_id_of(c)\n"
        },
    )
    assert _details(selection_violations(sources, tmp_path, {})) == [
        "mod.py:4 pick reads is_own_check",
        "mod.py:5 pick reads rule_id_of",
    ]


def test_s1_function_passed_by_name_fires(tmp_path: Path) -> None:
    """A reference that is not a call (the function handed on) is flagged too."""
    sources = _plant(tmp_path, {"mod.py": "from pkg.compiler import is_own_check\nUSE = is_own_check\n"})
    assert _details(selection_violations(sources, tmp_path, {})) == ["mod.py:2 <module> reads is_own_check"]


def test_s1_allowed_function_is_quiet_and_a_stale_entry_fires(tmp_path: Path) -> None:
    """A listed function may read the test; a listed function that does not fails as stale."""
    sources = _plant(
        tmp_path,
        {"mod.py": "from pkg.compiler import is_own_check\ndef lint(rule):\n    return is_own_check(rule.id, 'a')\n"},
    )
    allowed = {"mod.py::lint": "lint", "mod.py::gone": "gone"}
    assert selection_violations(sources, tmp_path, allowed) == []
    assert _details(stale_allowance_violations(sources, tmp_path, allowed)) == [
        "mod.py::gone is allowed but selects no check"
    ]


def test_s1_selector_module_and_rule_id_owner_are_not_scanned(tmp_path: Path) -> None:
    """The selector module holds `is_own_check`, and `not_evaluated.py` defines `rule_id_of`."""
    sources = _plant(
        tmp_path,
        {
            SELECTOR_MODULE: "def checks_run(r, c):\n    return [x for x in c if is_own_check(r, x.id)]\n",
            OWNER_OF_RULE_ID: "def rule_id_of(i):\n    return i\nX = rule_id_of\n",
        },
    )
    assert selection_violations(sources, tmp_path, {}) == []


def test_s2_comprehension_filtering_by_type_fires(tmp_path: Path) -> None:
    """`[c for c in rule.checks if c.type != "deterministic"]` selects checks outside the owner."""
    sources = _plant(
        tmp_path, {"mod.py": "def pick(rule):\n    return [c for c in rule.checks if c.type != 'deterministic']\n"}
    )
    assert _details(selection_violations(sources, tmp_path, {})) == ["mod.py:2 pick filters `.checks` itself"]


def test_s2_loop_skipping_by_type_fires(tmp_path: Path) -> None:
    """A `for` loop over `rule.checks` that `continue`s past a type selects checks outside the owner."""
    sources = _plant(
        tmp_path,
        {
            "mod.py": "def run(rule):\n    for check in rule.checks:\n"
            "        if check.type not in ('mechanical', 'content_query'):\n            continue\n        use(check)\n"
        },
    )
    assert _details(selection_violations(sources, tmp_path, {})) == ["mod.py:2 run filters `.checks` itself"]


def test_s2_any_over_checks_by_type_fires(tmp_path: Path) -> None:
    """A generator expression is a comprehension too."""
    sources = _plant(
        tmp_path, {"mod.py": "def has(rule):\n    return any(c.type == 'deterministic' for c in rule.checks)\n"}
    )
    assert _details(selection_violations(sources, tmp_path, {})) == ["mod.py:2 has filters `.checks` itself"]


def test_s2_id_prefix_filter_fires(tmp_path: Path) -> None:
    """Selecting by the prefix of a check id is selecting by rule."""
    sources = _plant(
        tmp_path,
        {"mod.py": "def own(rule):\n    return [c for c in rule.checks if c.id.startswith(prefix(rule))]\n"},
    )
    assert _details(selection_violations(sources, tmp_path, {})) == ["mod.py:2 own filters `.checks` itself"]


def test_s2_clean_shapes_are_quiet(tmp_path: Path) -> None:
    """Calling `checks_run`, reading every check, and filtering the list it returned all pass."""
    sources = _plant(
        tmp_path,
        {
            "mod.py": "def run(rule):\n"
            "    for check in checks_run(rule.id, rule.checks, ''):\n"
            "        if check.type != 'mechanical':\n            continue\n"
            "    return [c.id for c in rule.checks]\n"
            "def has(rule):\n"
            "    return any(c.type == 'deterministic' for c in checks_run(rule.id, rule.checks, ''))\n"
            "def inherit(rule, parent, replaced):\n"
            "    return [c for c in parent.checks if c.id not in replaced]\n"
            "def files(rule):\n    return [f for f in rule.files if f.type == 'config']\n"
        },
    )
    assert selection_violations(sources, tmp_path, {}) == []
    assert selection_violations(sources, tmp_path, {}) == []
