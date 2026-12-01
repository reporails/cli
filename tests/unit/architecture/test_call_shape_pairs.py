"""The call-shape metric's pair column: a measured number, never a floor.

A pair is two parameter names (`self` / `cls` left out) one function takes together; a recurring pair is one
that at least 3 functions of the package take. The planted package has one pair taken by 3 functions and one
taken by 2. Nothing here asserts a pair count of the real package.
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from call_shape import format_table, format_top_pairs, pair_counts  # noqa: E402

pytestmark = pytest.mark.architecture

_FILES = {
    "__init__.py": "",
    "alpha/__init__.py": "",
    "alpha/funcs.py": (
        "def one(root, home):\n    return root, home\n"
        "def two(home, root, extra=1):\n    return root, home, extra\n"
        "class Svc:\n    def three(self, root, *, home):\n        return root, home\n"
        "def lone(root, other):\n    return root, other\n"
    ),
    "beta/__init__.py": "",
    "beta/funcs.py": "def left(a, b):\n    return a, b\ndef right(b, a):\n    return a, b\n",
}

Planted = tuple[Counter[str], Counter[tuple[str, str]]]


@pytest.fixture(scope="module")
def planted(tmp_path_factory: pytest.TempPathFactory) -> Planted:
    """`pair_counts` of a planted package."""
    pkg = tmp_path_factory.mktemp("pairs") / "src" / "plant"
    for name, text in _FILES.items():
        path = pkg / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return pair_counts(pkg)


def test_pair_in_three_functions_is_reported(planted: Planted) -> None:
    """The column counts the 3 functions taking (home, root); the top-pairs line names it with its count."""
    per_node, top = planted
    table = format_table({}, Counter(), Counter(), per_node)
    row = next(line.split() for line in table if line.startswith("alpha"))
    assert row[-1] == "3"
    assert top[("home", "root")] == 3
    assert "home+root 3" in format_top_pairs(top)


def test_pair_in_two_functions_is_not_reported(planted: Planted) -> None:
    """A pair two functions take does not recur: no column count, no top-pairs entry."""
    per_node, top = planted
    assert per_node["beta"] == 0
    assert ("a", "b") not in top
    line = format_top_pairs(top)
    assert "a+b" not in line
    assert "other+root" not in line
