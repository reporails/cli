"""The call-shape metric's movable column: a function is I/O by what its body does, never by its module.

A planted package has a module that owns file writes (`write_json_atomic`) beside a pure function, a function
probing the filesystem, a function calling the writer, and a function calling a run-context method.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from call_shape import movable_functions, probe_lines, typed_build  # noqa: E402

pytestmark = pytest.mark.architecture

_FILES = {
    "__init__.py": "",
    "core/__init__.py": "",
    "core/platform/__init__.py": "",
    "core/platform/config/__init__.py": "",
    "core/platform/config/run_context.py": "class RunContext:\n    def home(self) -> str:\n        return 'h'\n",
    "core/platform/utils/__init__.py": "",
    "core/platform/utils/utils.py": (
        "def write_json_atomic(path: str, text: str) -> None:\n"
        "    with open(path, 'w') as handle:\n"
        "        handle.write(text)\n\n\n"
        "def path_key(path: str) -> str:\n"
        "    return path.lower()\n"
    ),
    "core/lint/__init__.py": "",
    "core/lint/uses.py": (
        "from pathlib import Path\n\n"
        "from reporails_cli.core.platform.config.run_context import RunContext\n"
        "from reporails_cli.core.platform.utils.utils import write_json_atomic\n\n\n"
        "def probes(path: Path) -> bool:\n"
        "    return path.exists()\n\n\n"
        "def writes(path: str) -> None:\n"
        "    write_json_atomic(path, '{}')\n\n\n"
        "def reads_home(run: RunContext) -> str:\n"
        "    return run.home()\n\n\n"
        "def pure(name: str) -> str:\n"
        "    return name.strip()\n"
    ),
}


@pytest.fixture(scope="module")
def movable(tmp_path_factory: pytest.TempPathFactory) -> set[str]:
    """Short names of the movable functions of the planted package."""
    root = tmp_path_factory.mktemp("movable")
    pkg = root / "src" / "reporails_cli"
    for name, text in _FILES.items():
        path = pkg / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    config = root / "mypy.ini"
    config.write_text(f"[mypy]\nmypy_path = {root / 'src'}\n", encoding="utf-8")
    _, names = movable_functions(typed_build(pkg, config), pkg)
    return {name.rsplit(".", 1)[-1] for name in names}


def test_a_pure_function_in_an_io_module_is_movable(movable: set[str]) -> None:
    """`path_key` shares a module with the file writer and stays movable; the writer itself does not."""
    assert "path_key" in movable
    assert "write_json_atomic" not in movable


def test_a_metadata_probe_is_io(movable: set[str]) -> None:
    """A function that only calls `exists()` touches the filesystem and is not movable."""
    assert "probes" not in movable


def test_a_caller_of_io_and_a_run_context_method_are_io(movable: set[str]) -> None:
    """Calling an I/O function, or a run-context method, makes the caller I/O; a pure function stays movable."""
    assert "writes" not in movable
    assert "reads_home" not in movable
    assert "pure" in movable


@pytest.mark.parametrize(
    ("body", "lines"),
    [
        ("p.exists()\n", [1]),
        ("x = 1\nq = p.stat()\n", [2]),
        ("p.is_file() or p.is_dir() or p.resolve()\n", [1, 1, 1]),
        ("p.read_text()\nx = s.strip()\n", []),
    ],
)
def test_probe_lines_name_each_metadata_probe(body: str, lines: list[int]) -> None:
    """Each probe call is reported at its line; a content read is not a probe."""
    assert probe_lines(ast.parse(body)) == lines
