"""The tests that read the one typed build run on one xdist worker.

The grouping hook in `conftest.py` adds `xdist_group("typed_build")`. xdist suffixes node ids with `@<group>` in
its own `pytest_collection_modifyitems`, so a mark added after that hook ran groups nothing and each worker
building the ~1 GB typed build timed out under load. The real hook runs here, in a subprocess under
`-n 3 --dist loadgroup`, over cheap stand-ins for the fixture, and every test that requests it must report one
worker. Why a unit test: the subprocess run is pure test-support logic no upper tier reaches.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytest_plugins = ["pytester"]

REAL_CONFTEST = Path(__file__).resolve().parent / "conftest.py"

_CONFTEST = f"""
import importlib.util

import pytest

_spec = importlib.util.spec_from_file_location("real_architecture_conftest", {str(REAL_CONFTEST)!r})
_real = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_real)

pytest_collection_modifyitems = _real.pytest_collection_modifyitems


@pytest.fixture(scope="session")
def real_typed_build():
    return object()
"""

_WORKER_LINE = re.compile(r"^\[(gw\d+)\].*?(?:PASSED|FAILED|ERROR)\s+(\S+)", re.MULTILINE)


def _module(count: int, uses_build: bool) -> str:
    arg = "real_typed_build" if uses_build else ""
    return "\n\n".join(f"def test_case_{i}({arg}):\n    assert True" for i in range(count)) + "\n"


@pytest.mark.architecture
@pytest.mark.subsys_gates
def test_tests_reading_the_typed_build_share_one_worker(pytester: pytest.Pytester) -> None:
    pytester.makeconftest(_CONFTEST)
    for name in ("test_build_a", "test_build_b", "test_build_c"):
        pytester.makepyfile(**{name: _module(2, uses_build=True)})
    for name in ("test_free_a", "test_free_b", "test_free_c"):
        pytester.makepyfile(**{name: _module(4, uses_build=False)})

    result = pytester.runpytest_subprocess("-v", "-n", "3", "--dist", "loadgroup", "-p", "no:cacheprovider")

    ran = _WORKER_LINE.findall(result.stdout.str())
    build_workers = [worker for worker, node in ran if "test_build_" in node]
    free_workers = {worker for worker, node in ran if "test_free_" in node}
    assert len(ran) == 18, result.stdout.str()
    assert len(build_workers) == 6, result.stdout.str()
    assert len(set(build_workers)) == 1, build_workers
    assert free_workers, "the tests not reading the build ran nowhere"
