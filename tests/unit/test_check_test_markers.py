"""The marker checker and the tagger: `requires_model` of a test that calls the real scope-map builder,
and the lane, subsystem and module floors for pytest tests and behave scenarios."""

from __future__ import annotations

import importlib.util
import json
import sys
import textwrap
from pathlib import Path
from types import ModuleType

import pytest

pytestmark = [
    pytest.mark.unit,
    pytest.mark.subsys_gates,
    pytest.mark.module(
        "scripts/check_test_markers.py",
        "scripts/tag_tests.py",
        "scripts/test_tags.py",
    ),
]

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
SCRIPT = SCRIPTS / "check_test_markers.py"
TAGGER = SCRIPTS / "tag_tests.py"

HEADER = "import pytest\npytestmark = [pytest.mark.unit, pytest.mark.subsys_gates]\n"

SRC_MODULE = "src/reporails_cli/core/cache/store.py"
OTHER_MODULE = "src/reporails_cli/core/cache/other.py"
TAGGED = (
    "import pytest\n"
    f'pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates, pytest.mark.module("{SRC_MODULE}")]\n'
    "def test_a():\n    pass\n"
)
FEATURE_OK = f"""@subsys_gates
Feature: f
  @e2e @module:{SRC_MODULE}
  Scenario: s
    Given x
"""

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
    setattr(checker, "ROOT", tmp_path)  # noqa: B010
    setattr(checker, "TESTS", tmp_path / "tests")  # noqa: B010
    gaps = checker._audit_file(path, {"subsys_gates"}, checker._src_entries())
    flagged = [g for g in gaps if "requires_model" in g[1]]
    assert bool(flagged) is needs_model, gaps


@pytest.fixture(scope="module")
def tagger() -> ModuleType:
    spec = importlib.util.spec_from_file_location("tag_tests_under_test", TAGGER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # `@dataclass` resolves its module through `sys.modules`
    spec.loader.exec_module(module)
    return module


def _plant(root: Path, *, pytest_src: str | None = TAGGED, feature_src: str | None = FEATURE_OK) -> None:
    """A tree with two source modules, a registered subsystem marker, a backbone and the given tests."""
    for module in (SRC_MODULE, OTHER_MODULE):
        (root / module).parent.mkdir(parents=True, exist_ok=True)
        (root / module).write_text("X = 1\n", encoding="utf-8")
    (root / "tests" / "unit").mkdir(parents=True, exist_ok=True)
    (root / "tests" / "behave").mkdir(parents=True, exist_ok=True)
    (root / ".ails").mkdir(exist_ok=True)
    (root / ".ails" / "backbone.yml").write_text(
        "subsystems:\n  gates:\n    modules:\n      - src/reporails_cli/core/cache/store.py\n"
        "  other:\n    modules:\n      - src/reporails_cli/core/cache/other.py\n",
        encoding="utf-8",
    )
    (root / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\nmarkers = ["unit: u", "module(path): m", "subsys_gates", "subsys_other"]\n',
        encoding="utf-8",
    )
    if pytest_src is not None:
        (root / "tests" / "unit" / "test_case.py").write_text(pytest_src, encoding="utf-8")
    if feature_src is not None:
        (root / "tests" / "behave" / "case.feature").write_text(feature_src, encoding="utf-8")
    baseline = {"untagged_modules": [OTHER_MODULE]}
    (root / "tests" / "module_tag_baseline.json").write_text(json.dumps(baseline), encoding="utf-8")


def _run(
    checker: ModuleType, root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *args: str
) -> tuple[int, str]:
    monkeypatch.setattr(checker, "ROOT", root)
    monkeypatch.setattr(checker, "TESTS", root / "tests")
    monkeypatch.setattr(sys, "argv", ["check_test_markers.py", *args])
    code = checker.main()
    return code, capsys.readouterr().out


def test_a_fully_tagged_tree_passes(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _plant(tmp_path)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert (code, "all tagged correctly" in out) == (0, True), out


PYTEST_GAPS = {
    "no module tag": (
        "import pytest\npytestmark = [pytest.mark.unit, pytest.mark.subsys_gates]\ndef test_a():\n    pass\n",
        "test_case.py::test_a: no module marker",
    ),
    "module path that is not on disk": (
        TAGGED.replace(SRC_MODULE, "src/reporails_cli/core/cache/gone.py"),
        "test_case.py::test_a: module path does not exist: src/reporails_cli/core/cache/gone.py",
    ),
    "class level module tag counts": (
        "import pytest\n"
        "class TestX:\n"
        f'    pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates, pytest.mark.module("{SRC_MODULE}")]\n'
        "    def test_a(self):\n        pass\n",
        None,
    ),
    "unregistered subsystem": (
        TAGGED.replace("subsys_gates", "subsys_unknown"),
        "test_case.py::test_a: unknown subsystem tag(s)",
    ),
    "no subsystem": (
        TAGGED.replace("pytest.mark.subsys_gates, ", ""),
        "test_case.py::test_a: no subsys_* marker",
    ),
    "exempt lane needs no module": (
        "import pytest\npytestmark = [pytest.mark.architecture]\ndef test_a():\n    pass\n",
        None,
    ),
}


@pytest.mark.parametrize("name", sorted(PYTEST_GAPS))
def test_pytest_tag_floors_print_the_test_and_the_reason(
    name: str,
    checker: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source, expected = PYTEST_GAPS[name]
    _plant(tmp_path, pytest_src=source, feature_src=None)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    if expected is None:
        assert "tests/unit/test_case.py" not in out, out
        return
    assert code == 1, out
    assert f"tests/unit/{expected}" in out, out


FEATURE_GAPS = {
    "no lane": (FEATURE_OK.replace("@e2e ", "@regression "), "no lane tag"),
    "no subsystem": (FEATURE_OK.replace("@subsys_gates\n", ""), "no @subsys_ tag"),
    "no module": (FEATURE_OK.replace(f" @module:{SRC_MODULE}", ""), "no @module: tag"),
    "unregistered subsystem": (FEATURE_OK.replace("subsys_gates", "subsys_nope"), "unknown subsystem tag(s)"),
    "module path not on disk": (FEATURE_OK.replace("store.py", "gone.py"), "module path does not exist"),
}


@pytest.mark.parametrize("name", sorted(FEATURE_GAPS))
def test_behave_scenario_tag_floors_print_the_scenario_line_and_the_reason(
    name: str,
    checker: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source, reason = FEATURE_GAPS[name]
    _plant(tmp_path, pytest_src=None, feature_src=source)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert any(line.startswith("tests/behave/case.feature:") and reason in line for line in out.splitlines()), out


def test_a_source_module_no_test_is_tagged_with_fails_unless_the_baseline_lists_it(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _plant(tmp_path)
    (tmp_path / "tests" / "module_tag_baseline.json").write_text('{"untagged_modules": []}', encoding="utf-8")
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert f"{OTHER_MODULE}: src module no test or scenario is tagged with" in out


def test_a_baseline_entry_that_is_now_tagged_fails_so_the_list_only_shrinks(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _plant(tmp_path)
    baseline = {"untagged_modules": [OTHER_MODULE, SRC_MODULE]}
    (tmp_path / "tests" / "module_tag_baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert f"{SRC_MODULE}: stale entry" in out


def test_write_baseline_records_the_untagged_modules_and_refuses_to_grow_it(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _plant(tmp_path)
    baseline_path = tmp_path / "tests" / "module_tag_baseline.json"
    baseline_path.unlink()
    code, _ = _run(checker, tmp_path, monkeypatch, capsys, "--write-baseline")
    assert code == 0
    assert json.loads(baseline_path.read_text(encoding="utf-8")) == {"untagged_modules": [OTHER_MODULE]}
    (tmp_path / "tests" / "unit" / "test_case.py").write_text(
        TAGGED.replace(f'pytest.mark.module("{SRC_MODULE}")', f'pytest.mark.module("{OTHER_MODULE}")'),
        encoding="utf-8",
    )
    (tmp_path / "tests" / "behave" / "case.feature").unlink()
    code, out = _run(checker, tmp_path, monkeypatch, capsys, "--write-baseline")
    assert (code, f"{SRC_MODULE}: would grow" in out) == (1, True), out


def test_the_tagger_adds_a_derived_subsystem_beside_one_a_scenario_already_carries(
    tagger: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    feature = FEATURE_OK.replace(f"@module:{SRC_MODULE}", f"@module:{SRC_MODULE} @module:{OTHER_MODULE}")
    _plant(tmp_path, pytest_src=None, feature_src=feature)
    monkeypatch.setattr(tagger, "ROOT", tmp_path)
    assert tagger.main() == 0
    path = tmp_path / "tests" / "behave" / "case.feature"
    after = path.read_text(encoding="utf-8")
    assert "@subsys_other\n  Scenario: s" in after
    assert after.count("@subsys_gates") == 1
    assert tagger.main() == 0
    assert path.read_text(encoding="utf-8") == after


def test_the_tagger_fills_the_subsystem_of_a_guarded_module_and_is_idempotent(
    tagger: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    py_source = (
        "import pytest\n"
        f'pytestmark = [pytest.mark.module("{SRC_MODULE}")]\n'
        "def test_a():\n    pass\n"
        "@pytest.mark.architecture\n"
        "def test_arch():\n    pass\n"
    )
    feature = FEATURE_OK.replace("@subsys_gates\n", "")
    _plant(tmp_path, pytest_src=py_source, feature_src=feature)
    monkeypatch.setattr(tagger, "ROOT", tmp_path)
    assert tagger.main() == 0
    py_after = (tmp_path / "tests" / "unit" / "test_case.py").read_text(encoding="utf-8")
    feature_after = (tmp_path / "tests" / "behave" / "case.feature").read_text(encoding="utf-8")
    assert py_after.count("@pytest.mark.subsys_gates") == 1
    assert "@pytest.mark.unit\n@pytest.mark.subsys_gates\ndef test_a" in py_after
    assert "@subsys_gates\n  Scenario: s" in feature_after
    assert tagger.main() == 0
    assert (tmp_path / "tests" / "unit" / "test_case.py").read_text(encoding="utf-8") == py_after
    assert (tmp_path / "tests" / "behave" / "case.feature").read_text(encoding="utf-8") == feature_after
