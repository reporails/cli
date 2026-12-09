"""Unit tests for the run-line ownership count of scripts/test_coverage_map.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates, pytest.mark.module("scripts/test_coverage_map.py")]

_SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


test_coverage_map = _load("test_coverage_map")

_T = "tests/unit/test_x.py::test_a"


def test_only_run_phase_lines_count_toward_ownership() -> None:
    contexts = {
        "src/p/home.py": {"1": [f"{_T}|setup"], "2": [f"{_T}|setup", f"{_T}|teardown"]},
        "src/p/work.py": {"7": [f"{_T}|run"], "8": [f"{_T}|run", f"{_T}|setup"]},
    }
    counts = test_coverage_map.run_line_counts(contexts)
    assert counts == {_T: {"src/p/work.py": 2}}


def test_read_map_names_ids_through_the_given_mapping_and_by_test_phase_otherwise(tmp_path: Path) -> None:
    from coverage import CoverageData

    root = tmp_path.resolve()
    source = root / "src"
    source.mkdir()
    module_file = source / "m.py"
    module_file.write_text("\n" * 10, encoding="utf-8")
    data = CoverageData(basename=str(root / ".coverage"), suffix=None)
    for context, lines in ((f"{_T}|run", [1, 2]), (f"{_T}|setup", [2, 3]), ("", [4])):
        data.set_context(context)
        data.add_lines({str(module_file): lines})
    data.write()
    default = test_coverage_map.read_map(root / ".coverage", source, root)
    assert default == {"src/m.py": {"1": [_T], "2": [_T], "3": [_T]}}
    custom = test_coverage_map.read_map(
        root / ".coverage", source, root, lambda contexts: sorted({f"id:{c}" for c in contexts})
    )
    assert custom["src/m.py"]["4"] == ["id:"]
    assert custom["src/m.py"]["2"] == [f"id:{_T}|run", f"id:{_T}|setup"]


def test_the_ownership_sidecar_sits_beside_the_map() -> None:
    assert test_coverage_map.owners_path(Path("a/map.json")) == Path("a/map.owners.json")
