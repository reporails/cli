"""The tag library owns every constant the tag tooling shares: no script holds a second copy of one.

`scripts/test_tags.py` owns the source package, the backbone path, the shared layers and the source roots; the
selector, the marker checker and the tagger import them. A module-level constant in one of those scripts whose
value equals a literal constant of the library is a copy, and the test names it.

Each check runs on the real scripts, and on a scratch copy of a real script with one library constant planted in it.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.unit,
    pytest.mark.subsys_gates,
    pytest.mark.module("scripts/test_select.py", "scripts/check_test_markers.py", "scripts/tag_tests.py"),
]

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
LIBRARY = SCRIPTS / "test_tags.py"
GUARDED = ("test_select.py", "check_test_markers.py", "tag_tests.py")
Literal = str | tuple[object, ...] | frozenset[object]


def _spelled(node: ast.expr, known: dict[str, Literal]) -> object:
    """The value of a string, tuple, set or `frozenset(...)` literal, a name of an earlier constant standing for
    its value; raises `ValueError` for any other expression."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and node.id in known:
        return known[node.id]
    if isinstance(node, (ast.Tuple, ast.Set)):
        items = [_spelled(item, known) for item in node.elts]
        return tuple(items) if isinstance(node, ast.Tuple) else frozenset(items)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "frozenset" and node.args:
        return frozenset(_spelled(node.args[0], known))  # type: ignore[call-overload]
    raise ValueError(ast.dump(node))


def _literal(node: ast.expr, known: dict[str, Literal]) -> Literal | None:
    """The string, tuple or frozenset a constant's value spells; None for anything else or an empty collection."""
    try:
        value = _spelled(node, known)
    except (ValueError, TypeError):
        return None
    if isinstance(value, (str, tuple, frozenset)) and value:
        return value
    return None


def _constants(source: str) -> dict[str, Literal]:
    """Each module-level constant of `source` whose value is a string, tuple or frozenset literal."""
    found: dict[str, Literal] = {}
    for stmt in ast.parse(source).body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name, value = stmt.targets[0].id, stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            name, value = stmt.target.id, stmt.value
        else:
            continue
        literal = _literal(value, found)
        if literal is not None:
            found[name] = literal
    return found


def copied_constants(script: str, library: str) -> list[str]:
    """`NAME = <library NAME>` for each constant of `script` equal to a literal constant of `library`."""
    owned = _constants(library)
    return [
        f"{name} repeats {owner}"
        for name, value in _constants(script).items()
        for owner, held in owned.items()
        if value == held
    ]


def test_the_library_holds_literal_constants_to_compare_against() -> None:
    owned = _constants(LIBRARY.read_text(encoding="utf-8"))

    assert owned["SRC_PACKAGE"] == "src/reporails_cli"
    assert owned["SHARED_LAYER_NAMES"] == ("contract", "dto", "policy")
    assert owned["SOURCE_ROOTS"] == ("src/reporails_cli", "scripts", ".githooks", "tests")


@pytest.mark.parametrize("script", GUARDED)
def test_no_tag_script_repeats_a_constant_of_the_tag_library(script: str) -> None:
    source = (SCRIPTS / script).read_text(encoding="utf-8")

    assert copied_constants(source, LIBRARY.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize(
    ("planted", "expected"),
    [
        pytest.param('SRC = "src/reporails_cli"\n', "SRC repeats SRC_PACKAGE", id="string"),
        pytest.param(
            'ROOTS = ("src/reporails_cli", "scripts", ".githooks", "tests")\n', "ROOTS repeats SOURCE_ROOTS", id="tuple"
        ),
        pytest.param(
            'SUFFIXES = frozenset({".py", ".js", ".css", ".html", ".sh"})\n',
            "SUFFIXES repeats SOURCE_SUFFIXES",
            id="frozenset",
        ),
    ],
)
@pytest.mark.parametrize("script", GUARDED)
def test_a_library_constant_planted_in_a_scratch_copy_of_a_script_is_named(
    tmp_path: Path, script: str, planted: str, expected: str
) -> None:
    scratch = tmp_path / script
    scratch.write_text((SCRIPTS / script).read_text(encoding="utf-8") + planted, encoding="utf-8")

    found = copied_constants(scratch.read_text(encoding="utf-8"), LIBRARY.read_text(encoding="utf-8"))

    assert expected in found
