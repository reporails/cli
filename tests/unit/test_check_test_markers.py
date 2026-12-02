"""The marker checker demands `requires_model` of a test only when it calls the real scope-map builder."""

from __future__ import annotations

import importlib.util
import textwrap
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_test_markers.py"

HEADER = "import pytest\npytestmark = [pytest.mark.unit, pytest.mark.subsys_gates]\n"

CASES = {
    "pure_stub": (
        """
        from reporails_cli.core.pipeline import check_one
        def test_x(monkeypatch):
            monkeypatch.setattr(check_one, "build_scope_map", lambda *a, **k: {})
        """,
        False,
    ),
    "setattr_spy": (
        """
        from reporails_cli.core.pipeline import check_one
        def test_x(monkeypatch):
            real = check_one.build_scope_map
            monkeypatch.setattr(check_one, "build_scope_map", lambda *a, **k: real(*a, **k))
        """,
        True,
    ),
    "patch_object_wraps": (
        """
        from unittest.mock import patch
        from reporails_cli.core.pipeline import check_one
        def test_x():
            with patch.object(check_one, "build_scope_map", wraps=check_one.build_scope_map):
                pass
        """,
        True,
    ),
    "spying_fixture": (
        """
        import pytest
        from reporails_cli.core.pipeline import check_one
        @pytest.fixture
        def scope_spy(monkeypatch):
            real = check_one.build_scope_map
            monkeypatch.setattr(check_one, "build_scope_map", lambda *a, **k: real(*a, **k))
        def test_x(scope_spy):
            pass
        """,
        True,
    ),
    "stubbing_fixture": (
        """
        import pytest
        from reporails_cli.core.pipeline import check_one
        @pytest.fixture
        def scope_stub(monkeypatch):
            monkeypatch.setattr(check_one, "build_scope_map", lambda *a, **k: {})
        def test_x(scope_stub):
            pass
        """,
        False,
    ),
    "helper_spy": (
        """
        from reporails_cli.core.pipeline import check_one
        def _record(monkeypatch):
            real = check_one.build_scope_map
            def spy(*a, **k):
                return real(*a, **k)
            monkeypatch.setattr(check_one, "build_scope_map", spy)
        def test_x(monkeypatch):
            _record(monkeypatch)
        """,
        True,
    ),
}


@pytest.fixture(scope="module")
def checker() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_test_markers_under_test", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize("name", sorted(CASES))
def test_model_marker_is_demanded_only_of_a_test_that_calls_the_real_scope_map(
    name: str, checker: ModuleType, tmp_path: Path
) -> None:
    source, needs_model = CASES[name]
    (tmp_path / "tests" / "unit").mkdir(parents=True)
    path = tmp_path / "tests" / "unit" / "test_case.py"
    path.write_text(HEADER + textwrap.dedent(source), encoding="utf-8")
    checker.ROOT, checker.TESTS = tmp_path, tmp_path / "tests"
    gaps = checker._audit_file(path, {"subsys_gates"}, checker._src_entries())
    flagged = [g for g in gaps if "requires_model" in g[1]]
    assert bool(flagged) is needs_model, gaps
