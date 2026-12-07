"""The marker checker and the tagger: `requires_model` of a test that calls the real scope-map builder,
and the lane, subsystem and module floors for pytest tests and behave scenarios."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import textwrap
import tomllib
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

REPO = Path(__file__).resolve().parents[2]

HEADER = "import pytest\npytestmark = [pytest.mark.unit, pytest.mark.subsys_gates]\n"

# Real source files and their real backbone subsystems (`.ails/backbone.yml`: `gates` lists
# `core/platform/policy/levels.py`; `caching` lists the folder `core/cache`).
SRC_MODULE = "src/reporails_cli/core/platform/policy/levels.py"
OTHER_MODULE = "src/reporails_cli/core/cache/removal.py"
# Trimmed from `.ails/backbone.yml` `subsystems:`.
BACKBONE = (
    "subsystems:\n"
    "  caching:\n    modules:\n      - src/reporails_cli/core/cache\n"
    "  gates:\n    modules:\n      - src/reporails_cli/core/platform/adapters/api_client.py\n"
    "      - src/reporails_cli/core/platform/policy/levels.py\n"
)
# Trimmed from `pyproject.toml` `[tool.pytest.ini_options].markers`: the lane, module, layer and
# subsystem entries are read from the real file, so the planted tree registers what the repo registers.
KEPT_MARKERS = {"unit", "module(path, ...)", "subsys_gates", "subsys_caching"}


def _real_marker_entries() -> list[str]:
    with (REPO / "pyproject.toml").open("rb") as fh:
        raw = tomllib.load(fh)["tool"]["pytest"]["ini_options"]["markers"]
    return [e for e in raw if e.split(":", 1)[0].strip() in KEPT_MARKERS or e.startswith("layer_")]


TAGGED = (
    "import pytest\n"
    f'pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates, pytest.mark.module("{SRC_MODULE}")]\n'
    "def test_a():\n    pass\n"
)
# Trimmed from `tests/behave/cache.feature`: a feature-level subsystem tag, a lane tag, a module tag.
FEATURE_OK = f"""@subsys_gates
Feature: `ails cache clear` removes the maps a check produced
  @e2e
  @module:{SRC_MODULE}
  Scenario: Clearing with no maps stored says there was nothing to clear
    Given a home holding the maps of an "ails check" run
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


def _plant(
    root: Path,
    *,
    pytest_src: str | None = TAGGED,
    feature_src: str | None = FEATURE_OK,
    markers: list[str] | None = None,
) -> None:
    """A tree with two source modules, the repo's marker registrations, a backbone and the given tests."""
    markers = _real_marker_entries() if markers is None else markers
    for module in (SRC_MODULE, OTHER_MODULE):
        (root / module).parent.mkdir(parents=True, exist_ok=True)
        (root / module).write_text("X = 1\n", encoding="utf-8")
    (root / "tests" / "unit").mkdir(parents=True, exist_ok=True)
    (root / "tests" / "behave").mkdir(parents=True, exist_ok=True)
    (root / ".ails").mkdir(exist_ok=True)
    (root / ".ails" / "backbone.yml").write_text(BACKBONE, encoding="utf-8")
    (root / "pyproject.toml").write_text(
        f"[tool.pytest.ini_options]\nmarkers = {json.dumps(markers)}\n", encoding="utf-8"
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
    "unregistered subsystem": (
        TAGGED.replace("subsys_gates", "subsys_unknown"),
        "test_case.py::test_a: unknown subsystem tag(s)",
    ),
    "no subsystem": (
        TAGGED.replace("pytest.mark.subsys_gates, ", ""),
        "test_case.py::test_a: no subsys_* marker",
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
    assert code == 1, out
    assert f"tests/unit/{expected}" in out, out


# Each accepted shape, with the modules the planted tree leaves untagged (the baseline lists them).
PYTEST_ACCEPTED = {
    "class level module tag counts": (
        "import pytest\n"
        "class TestX:\n"
        f'    pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates, pytest.mark.module("{SRC_MODULE}")]\n'
        "    def test_a(self):\n        pass\n",
        [OTHER_MODULE],
    ),
    "exempt lane needs no module": (
        "import pytest\npytestmark = [pytest.mark.architecture]\ndef test_a():\n    pass\n",
        [OTHER_MODULE, SRC_MODULE],
    ),
}


@pytest.mark.parametrize("name", sorted(PYTEST_ACCEPTED))
def test_pytest_tag_shapes_the_floors_accept_pass(
    name: str,
    checker: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source, untagged = PYTEST_ACCEPTED[name]
    _plant(tmp_path, pytest_src=source, feature_src=None)
    baseline = {"untagged_modules": untagged}
    (tmp_path / "tests" / "module_tag_baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert (code, "all tagged correctly" in out) == (0, True), out


FEATURE_GAPS = {
    "no lane": (FEATURE_OK.replace("@e2e\n", "@regression\n"), "no lane tag"),
    "no subsystem": (FEATURE_OK.replace("@subsys_gates\n", ""), "no @subsys_ tag"),
    "no module": (FEATURE_OK.replace(f"  @module:{SRC_MODULE}\n", ""), "no @module: tag"),
    "unregistered subsystem": (FEATURE_OK.replace("subsys_gates", "subsys_nope"), "unknown subsystem tag(s)"),
    "module path not on disk": (FEATURE_OK.replace("levels.py", "gone.py"), "module path does not exist"),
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


# `.gitignore` of a planted git repo, and whether the floor still counts `tests/unit/test_case.py`,
# the only test tagging `SRC_MODULE`. A clean checkout (what CI runs) never holds an ignored test file,
# so a module only an ignored test tags is untagged; an untracked file git does not ignore still counts.
IGNORE_CASES = {
    "ignored test file": ("tests/unit/test_case.py\n", False),
    "untracked test file git does not ignore": ("*.log\n", True),
}


@pytest.mark.parametrize("name", sorted(IGNORE_CASES))
def test_the_module_floor_counts_no_tag_from_a_test_file_git_ignores(
    name: str,
    checker: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ignore, counted = IGNORE_CASES[name]
    _plant(tmp_path, feature_src=None)
    (tmp_path / ".gitignore").write_text(ignore, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    gap = f"{SRC_MODULE}: src module no test or scenario is tagged with"
    assert (code, gap in out) == ((0, False) if counted else (1, True)), out


def test_a_source_file_git_ignores_is_not_one_the_module_floor_requires_tagged(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _plant(tmp_path)
    (tmp_path / ".gitignore").write_text(f"{OTHER_MODULE}\n", encoding="utf-8")
    (tmp_path / "tests" / "module_tag_baseline.json").write_text('{"untagged_modules": []}', encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert (code, "all tagged correctly" in out) == (0, True), out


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
    assert "@subsys_caching\n  Scenario: Clearing" in after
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
    assert "@subsys_gates\n  Scenario: Clearing" in feature_after
    assert tagger.main() == 0
    assert (tmp_path / "tests" / "unit" / "test_case.py").read_text(encoding="utf-8") == py_after
    assert (tmp_path / "tests" / "behave" / "case.feature").read_text(encoding="utf-8") == feature_after


# Shape trimmed from `tests/unit/test_folder_values.py`: a file-level `pytestmark` and a parametrized test.
PARAMETRIZED = (
    "import pytest\n"
    "pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates%s]\n"
    '@pytest.mark.parametrize(("value", "text"), [\n'
    '    pytest.param("/docs", "./docs", marks=%s),\n'
    '    ("docs", "docs"),\n'
    "])\n"
    "def test_a(value, text):\n    pass\n"
)
PARAM_MARK_LINE = 4


@pytest.mark.parametrize(
    "mark", [f'pytest.mark.module("{OTHER_MODULE}")', "pytest.mark.subsys_caching", "pytest.mark.integration"]
)
def test_a_module_subsystem_or_lane_mark_inside_one_param_case_is_refused_and_not_counted(
    mark: str,
    checker: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    file_level = f', pytest.mark.module("{SRC_MODULE}")'
    _plant(tmp_path, pytest_src=PARAMETRIZED % (file_level, mark), feature_src=None)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    refusal = [line for line in out.splitlines() if "tag the test, not one case" in line]
    assert code == 1, out
    assert len(refusal) == 1 and refusal[0].startswith("tests/unit/test_case.py::test_a:"), out
    assert f"line {PARAM_MARK_LINE}" in refusal[0], refusal


def test_a_param_case_mark_other_than_module_subsystem_or_lane_is_not_refused(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    file_level = f', pytest.mark.module("{SRC_MODULE}")'
    _plant(tmp_path, pytest_src=PARAMETRIZED % (file_level, "pytest.mark.slow"), feature_src=None)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert (code, "all tagged correctly" in out) == (0, True), out
    _plant(tmp_path, pytest_src=PARAMETRIZED % (file_level, "pytest.mark.subsys_caching"), feature_src=None)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert "subsys_caching mark set inside pytest.param at line 4: tag the test, not one case" in out, out


def test_a_lane_set_only_inside_one_param_case_is_refused_and_leaves_the_test_without_a_lane(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = PARAMETRIZED % (f', pytest.mark.module("{SRC_MODULE}")', "pytest.mark.unit")
    source = source.replace("pytest.mark.unit, pytest.mark.subsys_gates", "pytest.mark.subsys_gates", 1)
    _plant(tmp_path, pytest_src=source, feature_src=None)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert "tests/unit/test_case.py::test_a: no lane marker" in out, out
    assert "unit mark set inside pytest.param at line 4: tag the test, not one case" in out, out


def test_a_module_tag_set_only_inside_a_param_case_does_not_satisfy_the_module_floor(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = PARAMETRIZED % ("", f'pytest.mark.module("{SRC_MODULE}")')
    _plant(tmp_path, pytest_src=source, feature_src=None)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert "tests/unit/test_case.py::test_a: no module marker" in out, out


ROOTS_GAP = "module path is not a source file under"


def test_a_module_path_outside_the_source_roots_is_refused_with_the_allowed_roots(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = TAGGED.replace(SRC_MODULE, "pyproject.toml")
    _plant(tmp_path, pytest_src=source, feature_src=None)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    line = next((ln for ln in out.splitlines() if ROOTS_GAP in ln), "")
    assert code == 1, out
    assert line.startswith("tests/unit/test_case.py::test_a:"), out
    assert "pyproject.toml" in line and "src/reporails_cli" in line and "scripts" in line, line
    assert "line 3" in line, line


def test_a_scenario_module_path_outside_the_source_roots_is_refused(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _plant(tmp_path, pytest_src=None, feature_src=FEATURE_OK.replace(SRC_MODULE, "pyproject.toml"))
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert any(ln.startswith("tests/behave/case.feature:") and ROOTS_GAP in ln for ln in out.splitlines()), out


# Real test-side files (each exists in this repo): a test module, its conftest, a feature file and a step module.
TEST_FILES = [
    "tests/unit/test_cache.py",
    "tests/conftest.py",
    "tests/behave/cache.feature",
    "tests/behave/steps/cache_steps.py",
]


@pytest.mark.parametrize("test_file", TEST_FILES)
def test_a_test_file_named_as_a_module_is_refused_with_the_reason(
    test_file: str,
    checker: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _plant(tmp_path, pytest_src=TAGGED.replace(SRC_MODULE, test_file), feature_src=None)
    (tmp_path / test_file).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / test_file).write_text("X = 1\n", encoding="utf-8")
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    line = next((ln for ln in out.splitlines() if "a test file is not a module" in ln), "")
    assert code == 1, out
    assert line.startswith("tests/unit/test_case.py::test_a:"), out
    assert test_file in line and "tag the source it checks" in line and "line 3" in line, line


def test_a_maintainer_script_named_like_a_test_is_a_legal_module(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    script = "scripts/test_select.py"  # real source file; tagged by `tests/unit/test_test_select.py`
    (tmp_path / script).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / script).write_text("X = 1\n", encoding="utf-8")
    _plant(tmp_path, pytest_src=TAGGED.replace(SRC_MODULE, script), feature_src=None)
    baseline = {"untagged_modules": [OTHER_MODULE, SRC_MODULE]}
    (tmp_path / "tests" / "module_tag_baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert (code, "all tagged correctly" in out) == (0, True), out
    test_side = "tests/conftest.py"  # a real test-side file: refused where the script is accepted
    (tmp_path / test_side).write_text("X = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "unit" / "test_case.py").write_text(TAGGED.replace(SRC_MODULE, test_side), encoding="utf-8")
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert f"a test file is not a module; tag the source it checks: {test_side}" in out, out


def test_a_module_path_without_a_source_suffix_is_refused(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    not_source = "tests/module_tag_baseline.json"  # a real file under `tests/` that is data, not source
    _plant(tmp_path, pytest_src=TAGGED.replace(SRC_MODULE, not_source), feature_src=None)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert any("is not a source file (" in ln and not_source in ln for ln in out.splitlines()), out


def test_a_test_helper_module_and_a_git_hook_stay_taggable(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    helper, hook = "tests/suite_env.py", ".githooks/pre-push"  # both real, both tagged by real tests
    for real in (helper, hook):
        (tmp_path / real).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / real).write_text("X = 1\n", encoding="utf-8")
    _plant(tmp_path, pytest_src=TAGGED.replace(f'"{SRC_MODULE}"', f'"{helper}", "{hook}"'), feature_src=None)
    baseline = {"untagged_modules": [OTHER_MODULE, SRC_MODULE]}
    (tmp_path / "tests" / "module_tag_baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert (code, "all tagged correctly" in out) == (0, True), out
    suffixed_hook = ".githooks/pre-push.txt"  # a hook-folder file with a suffix is not a git hook
    (tmp_path / suffixed_hook).write_text("X = 1\n", encoding="utf-8")
    source = TAGGED.replace(f'"{SRC_MODULE}"', f'"{suffixed_hook}"')
    (tmp_path / "tests" / "unit" / "test_case.py").write_text(source, encoding="utf-8")
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert f"is not a source file (.css, .html, .js, .py, .sh, or a git hook): {suffixed_hook}" in out, out


@pytest.mark.parametrize("escaping", ["src/reporails_cli/../../pyproject.toml", "/etc/hosts.py"])
def test_a_module_path_that_leaves_the_repo_is_refused_once_with_the_allowed_roots(
    escaping: str,
    checker: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _plant(tmp_path, pytest_src=TAGGED.replace(SRC_MODULE, escaping), feature_src=None)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    refusals = [ln for ln in out.splitlines() if escaping in ln and ln.startswith("tests/unit/test_case.py::test_a:")]
    assert code == 1, out
    assert len(refusals) == 1 and ROOTS_GAP in refusals[0] and "line 3" in refusals[0], refusals
    assert "not repo-relative" not in out, out


def test_the_shared_layers_are_the_contract_dto_and_policy_folders_of_the_platform_core() -> None:
    spec = importlib.util.spec_from_file_location("test_tags_under_test", SCRIPTS / "test_tags.py")
    assert spec is not None and spec.loader is not None
    library = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = library  # `@dataclass` resolves its module through `sys.modules`
    spec.loader.exec_module(library)
    expected = tuple(f"src/reporails_cli/core/platform/{name}/" for name in ("contract", "dto", "policy"))
    assert tuple(library.SHARED_LAYERS) == expected
    assert [folder for folder in expected if not (REPO / folder).is_dir()] == []


# Real untagged source files of the roots beyond the Python package (each exists in this repo).
UNTAGGED_SOURCES = [
    "src/reporails_cli/bundled/xray/js/geometry.js",
    "src/reporails_cli/bundled/xray/css/panels.css",
    "src/reporails_cli/bundled/xray/index.html",
    "scripts/call_shape.py",
    ".githooks/pre-commit",
]


@pytest.mark.parametrize("source", UNTAGGED_SOURCES)
def test_a_source_file_of_any_declared_root_no_test_tags_fails_unless_the_baseline_lists_it(
    source: str,
    checker: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _plant(tmp_path)
    (tmp_path / source).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / source).write_text("X = 1\n", encoding="utf-8")
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert f"{source}: src module no test or scenario is tagged with" in out, out
    baseline = {"untagged_modules": sorted([OTHER_MODULE, source])}
    (tmp_path / "tests" / "module_tag_baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert (code, "all tagged correctly" in out) == (0, True), out


def test_an_untagged_test_helper_is_not_a_source_file_the_floor_requires_tagged(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _plant(tmp_path)
    (tmp_path / "tests" / "suite_env.py").write_text("X = 1\n", encoding="utf-8")  # real helper, taggable only
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert (code, "all tagged correctly" in out) == (0, True), out


@pytest.mark.parametrize("tag", ["pytest.mark.layer_core", "pytest.mark.layer_contract"])
def test_a_hand_written_layer_mark_is_refused(
    tag: str, checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = TAGGED.replace("pytest.mark.unit,", f"pytest.mark.unit, {tag},")
    _plant(tmp_path, pytest_src=source, feature_src=None)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert f"tests/unit/test_case.py::test_a: hand-written {tag.rsplit('.', 1)[1]} mark" in out, out


def test_a_hand_written_layer_tag_on_a_scenario_is_refused(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _plant(tmp_path, pytest_src=None, feature_src=FEATURE_OK.replace("@e2e", "@e2e @layer_core"))
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    lines = out.splitlines()
    assert any(ln.startswith("tests/behave/case.feature:") and "hand-written layer_core" in ln for ln in lines), out


def test_the_layer_marks_the_tag_library_derives_must_all_be_registered(
    checker: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    without_layers = [e for e in _real_marker_entries() if not e.startswith("layer_")]
    _plant(tmp_path, markers=without_layers)
    code, out = _run(checker, tmp_path, monkeypatch, capsys)
    assert code == 1, out
    assert "layer_contract" in out and "not registered in pyproject.toml" in out, out


def _collected(*args: str) -> list[str]:
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:randomly", *args],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    no_tests_selected = 5
    assert done.returncode in (0, no_tests_selected), done.stdout + done.stderr
    return [ln for ln in done.stdout.splitlines() if "::" in ln]


def test_the_layer_mark_selects_the_tests_tagged_with_a_module_of_that_layer() -> None:
    # `test_folder_values.py` tags `core/platform/contract/glob_pattern.py` and `core/platform/policy/exclusion.py`;
    # `test_cache.py` tags neither a contract nor a policy module.
    tagged = "tests/unit/test_folder_values.py"
    untagged = "tests/unit/test_cache.py"
    contract = _collected(tagged, untagged, "-m", "layer_contract")
    policy = _collected(tagged, untagged, "-m", "layer_policy")
    dto = _collected(tagged, untagged, "-m", "layer_dto")
    assert contract
    assert [ln for ln in contract if not ln.startswith(tagged)] == []
    assert policy == contract
    assert dto == []
    core = _collected(tagged, untagged, "-m", "layer_core")  # `test_cache.py` tags `core/mapper/full_map_cache.py`
    assert core
    assert [ln for ln in core if not ln.startswith(untagged)] == []
