"""A core leaf takes the plain value it computes on, never the object it would read one field of.

One arm over `core/` (outside `core/platform/config/` and `core/platform/adapters/`) and `formatters/`: a
function or method that takes `run: RunContext` or a project record (a class defined under
`core/platform/dto/`, NamedTuples included), reads exactly one field or accessor of it and passes it nowhere
fails. The caller reads the field and hands the leaf the value. A function that reads two fields, passes the
object on, returns it or stores it is orchestration and stays quiet.

Why: the floor holds functional core / imperative shell: a leaf computes on plain values, and the caller
that owns the object reads the field.

Exempt by declared type, never by a list:

- a parameter typed as a project `Protocol` (a port): passing a port down to the function that calls it is
  the design;
- a function referenced as a value anywhere in the package (a registry value, a callback handed where a
  `Callable` or `Protocol` is expected);
- a method whose class overrides a method a project base class declares, or implements a project `Protocol`
  that declares the method name.

The analysis (`one_field_leaves`), the `ast` parameter classifier and `FILE_OWNERS` (which
`test_file_io_owners.py` imports) live in `scripts/call_shape.py`, beside the typed `mypy` build the reach floor
shares through the `real_typed_build` session fixture in `tests/unit/architecture/conftest.py`; run as a
maintainer script it prints, per node, the object-typed parameters by kind, the movable-core count and the
recurring parameter pairs. The planted cases below run the same code on a tmp package. No allowlist.

Known limits: nested functions are not read (their types need a `mypy` visitor the compiled build does not
allow); a class counts as implementing a `Protocol` by its member names, not their types; a read through a local
alias (`r = run; r.home()`) counts as another use, and `getattr(run, "home")` counts as passing `run` on.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from call_shape import TypedBuild, leaves_per_node, one_field_leaves, typed_build  # noqa: E402

PKG = ROOT / "src" / "reporails_cli"

pytestmark = pytest.mark.architecture


def test_no_core_leaf_reads_one_field_of_an_object(real_typed_build: TypedBuild) -> None:
    """Every leaf under core/ and formatters/ takes the value its caller read off the run or the record."""
    leaves = one_field_leaves(real_typed_build, PKG)
    per_node = ", ".join(f"{node} {count}" for node, count in sorted(leaves_per_node(leaves, PKG).items()))
    lines = [f"{len(leaves)} one-field leaf(s) ({per_node}):"]
    lines.extend(f"  {leaf.site}" for leaf in leaves)
    lines.append("The leaf takes the value; its caller reads it.")
    assert not leaves, "\n".join(lines)


# ---- planted cases -------------------------------------------------------------------------

_RUN_CONTEXT = (
    "from pathlib import Path\n"
    "class RunContext:\n"
    "    def home(self) -> Path:\n        return Path('/')\n"
    "    def name(self) -> str:\n        return 'n'\n"
)

_RECORDS = (
    "from dataclasses import dataclass\n"
    "from typing import NamedTuple, Protocol\n"
    "@dataclass(frozen=True)\nclass Rec:\n    a: int\n    b: int\n"
    "class Row(NamedTuple):\n    left: int\n    right: int\n"
    "class Port(Protocol):\n    def exchange(self, rec: Rec) -> int: ...\n"
)

_LEAVES = (
    "from pathlib import Path\n"
    "from plant.core.platform.config.run_context import RunContext\n"
    "from plant.core.platform.dto.records import Port, Rec, Row\n"
    "def reads_accessor(run: RunContext) -> Path:\n    return run.home()\n"
    "def reads_field(rec: Rec) -> int:\n    return rec.a\n"
    "def reads_row_field(row: Row) -> int:\n    return row.left\n"
    "class Svc:\n"
    "    def reads(self, run: RunContext) -> str:\n        return run.name()\n"
    "def passes_run_on(run: RunContext) -> Path:\n    return reads_accessor(run)\n"
    "def reads_two_fields(rec: Rec) -> int:\n    return rec.a + rec.b\n"
    "def reads_one_and_keeps(rec: Rec) -> tuple[int, Rec]:\n    return rec.a, rec\n"
    "def registry_leaf(rec: Rec) -> int:\n    return rec.a\n"
    "def calls_port(port: Port) -> int:\n    return port.exchange(Rec(1, 2))\n"
    "class Impl:\n    def exchange(self, rec: Rec) -> int:\n        return rec.a\n"
    "class Base:\n    def produce(self, rec: Rec) -> int:\n        return rec.a + rec.b\n"
    "class Child(Base):\n    def produce(self, rec: Rec) -> int:\n        return rec.a\n"
)

_PLANT_FILES = {
    "__init__.py": "",
    "core/__init__.py": "",
    "core/platform/__init__.py": "",
    "core/platform/config/__init__.py": "",
    "core/platform/config/run_context.py": _RUN_CONTEXT,
    "core/platform/config/inside.py": (
        "from pathlib import Path\n"
        "from plant.core.platform.config.run_context import RunContext\n"
        "def config_leaf(run: RunContext) -> Path:\n    return run.home()\n"
    ),
    "core/platform/adapters/__init__.py": "",
    "core/platform/adapters/outside.py": (
        "from pathlib import Path\n"
        "from plant.core.platform.config.run_context import RunContext\n"
        "def adapter_leaf(run: RunContext) -> Path:\n    return run.home()\n"
    ),
    "core/platform/dto/__init__.py": "",
    "core/platform/dto/records.py": _RECORDS,
    "core/leaf/__init__.py": "",
    "core/leaf/funcs.py": _LEAVES,
    "core/leaf/registry.py": ("from plant.core.leaf.funcs import registry_leaf\nREGISTRY = {'leaf': registry_leaf}\n"),
    "formatters/__init__.py": "",
    "formatters/render.py": (
        "from pathlib import Path\n"
        "from plant.core.platform.config.run_context import RunContext\n"
        "def render_run(run: RunContext) -> Path:\n    return run.home()\n"
    ),
    "interfaces/__init__.py": "",
    "interfaces/entry.py": (
        "from pathlib import Path\n"
        "from plant.core.platform.config.run_context import RunContext\n"
        "def entry(run: RunContext) -> Path:\n    return run.home()\n"
    ),
}


@pytest.fixture(scope="module")
def plant_sites(tmp_path_factory: pytest.TempPathFactory) -> set[str]:
    """The sites the arm flags in a planted package (one small mypy build)."""
    root = tmp_path_factory.mktemp("plant")
    pkg = root / "src" / "plant"
    for name, text in _PLANT_FILES.items():
        path = pkg / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    config = root / "mypy.ini"
    config.write_text("[mypy]\nignore_missing_imports = True\n", encoding="utf-8")
    return {leaf.site for leaf in one_field_leaves(typed_build(pkg, config), pkg)}


@pytest.mark.parametrize(
    "site",
    [
        "core/leaf/funcs.py:reads_accessor(run: RunContext) reads home",
        "core/leaf/funcs.py:reads_field(rec: Rec) reads a",
        "core/leaf/funcs.py:reads_row_field(row: Row) reads left",
        "core/leaf/funcs.py:Svc.reads(run: RunContext) reads name",
        "formatters/render.py:render_run(run: RunContext) reads home",
    ],
)
def test_arm_fails_on_a_leaf_reading_one_field_or_accessor(plant_sites: set[str], site: str) -> None:
    """One accessor of `run`, one field of a dto record or NamedTuple, in a method, a function or a formatter."""
    assert site in plant_sites


@pytest.mark.parametrize(
    "name",
    [
        "passes_run_on",
        "reads_two_fields",
        "reads_one_and_keeps",
        "registry_leaf",
        "calls_port",
        "Impl.exchange",
        "Child.produce",
        "config_leaf",
        "adapter_leaf",
        "entry",
    ],
)
def test_arm_is_quiet_on_orchestration_and_declared_shapes(plant_sites: set[str], name: str) -> None:
    """Passing the object on, two fields, a stored object, a registry value, a port parameter, a Protocol
    implementation, a base-class override, and code outside the leaf scope are never flagged."""
    assert not [site for site in plant_sites if f":{name}(" in site]


def test_arm_flags_nothing_else(plant_sites: set[str]) -> None:
    """The planted package yields exactly the five one-field leaves."""
    assert len(plant_sites) == 5
