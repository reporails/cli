"""Unit tests for scripts/test_select.py (the change-scoped test selector), through its real `plan` entry.

Each test runs the script as a subprocess over small coverage maps written to a temp folder from real test ids
and real feature lines of this repository, and reads the printed plan:

- a source module with rows in the maps selects exactly the ids and scenarios its rows name;
- a JS asset under the x-ray bundle selects through the x-ray subsystem's Python modules;
- a step definition file selects the scenarios whose steps use its steps;
- `pyproject.toml` selects the whole unit suite as a named fallback;
- an absent map is announced and the selection falls back to the subsystem marker and the behave fallback;
- a document reaches no test and the plan says so;
- an id whose test file is gone is dropped and counted;
- an unreadable or malformed map and a git failure are refused with exit 2 naming the cause;
- one `run` drives the selected ids through the argfile to a green pytest.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates]

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "test_select.py"

REMOVAL = "src/reporails_cli/core/cache/removal.py"
XRAY_COST = "src/reporails_cli/core/xray/cost.py"
XRAY_GRAPH_DTO = "src/reporails_cli/core/platform/dto/xray_graph.py"
XRAY_JS = "src/reporails_cli/bundled/xray/js/geometry.js"

CACHE_ID = "tests/unit/test_cache.py::TestFullMapIdentity::test_identity_changes_on_content_change"
COST_IDS = (
    "tests/unit/xray/test_xray_cost.py::test_an_unknown_model_has_no_cost_and_is_named",
    "tests/unit/xray/test_xray_cost.py::test_a_malformed_price_list_raises",
)
GRAPH_ID = (
    "tests/unit/xray/test_xray_graph.py::test_a_subagent_that_ends_on_a_text_reply_returns_it_and_one_that_ends_"
    "on_a_call_does_not[meta0-tail0-250-returned-22-250.0]"
)
CACHE_SCENARIOS = ("tests/behave/cache.feature:7", "tests/behave/cache.feature:17")
OPEN_SCENARIOS = ("tests/behave/xray_open.feature:4", "tests/behave/xray_open.feature:12")


@dataclass(frozen=True)
class Maps:
    test: Path
    scenario: Path


def _rows(files: dict[str, tuple[str, ...]]) -> dict[str, dict[str, list[str]]]:
    """A map body: each file's ids spread over lines 10, 11, ... as the real maps list them."""
    return {name: {str(10 + n): [i] for n, i in enumerate(ids)} for name, ids in files.items()}


@pytest.fixture
def maps(tmp_path: Path) -> Maps:
    """Two small maps: the cache module reached by the cache ids, the x-ray modules by the x-ray ids."""
    tests = {REMOVAL: (CACHE_ID,), XRAY_COST: COST_IDS, XRAY_GRAPH_DTO: (GRAPH_ID,)}
    scenarios = {REMOVAL: CACHE_SCENARIOS, XRAY_COST: OPEN_SCENARIOS}
    test_map, scenario_map = tmp_path / "pytest.json", tmp_path / "behave.json"
    test_map.write_text(json.dumps(_rows(tests)), encoding="utf-8")
    scenario_map.write_text(json.dumps(_rows(scenarios)), encoding="utf-8")
    return Maps(test_map, scenario_map)


def _select(command: str, args: list[str], test_map: Path, scenario_map: Path) -> subprocess.CompletedProcess[str]:
    maps = ["--test-map", str(test_map), "--scenario-map", str(scenario_map)]
    cmd = [sys.executable, str(SCRIPT), command, *args, *maps]
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False, timeout=300)


def _plan(files: list[str], maps: Maps) -> str:
    done = _select("plan", ["--files", *files], maps.test, maps.scenario)
    assert done.returncode == 0, done.stderr
    return done.stdout


def _block(out: str, file: str) -> list[str]:
    """The indented lines the plan prints under a changed file's name."""
    lines = out.splitlines()
    start = lines.index(file)
    end = next((i for i in range(start + 1, len(lines)) if not lines[i].startswith("  ")), len(lines))
    return lines[start + 1 : end]


def _picked(block: list[str], kind: str) -> set[str]:
    """The ids the rule line of a file's block lists under `kind` (`pytest`, `behave` or `markers`)."""
    _, _, selected = block[0].partition(" -> ")
    for part in selected.split("; "):
        if part.startswith(kind):
            return set(part.partition(": ")[2].split(", "))
    return set()


def test_a_core_module_selects_exactly_the_ids_its_rows_name(maps: Maps) -> None:
    block = _block(_plan([REMOVAL], maps), REMOVAL)

    assert block[0].startswith("  rule 1 (map rows)")
    assert _picked(block, "pytest") == {CACHE_ID}
    assert _picked(block, "behave") == set(CACHE_SCENARIOS)
    assert not any("FALLBACK" in line for line in block)


def test_a_js_asset_under_the_xray_bundle_selects_through_the_xray_subsystem(maps: Maps) -> None:
    block = _block(_plan([XRAY_JS], maps), XRAY_JS)

    assert block[0].startswith("  rule 3 (source asset)")
    assert _picked(block, "pytest") == {*COST_IDS, GRAPH_ID}
    assert _picked(block, "behave") == set(OPEN_SCENARIOS)
    assert not any("FALLBACK" in line for line in block)


def test_a_step_definition_file_selects_the_scenarios_that_use_its_steps(maps: Maps) -> None:
    steps = "tests/behave/steps/cache_steps.py"
    feature = ROOT / "tests/behave/cache.feature"
    heads = [
        n
        for n, text in enumerate(feature.read_text(encoding="utf-8").splitlines(), 1)
        if text.lstrip().startswith("Scenario:")
    ]
    assert heads

    block = _block(_plan([steps], maps), steps)

    assert block[0].startswith("  rule 6 (step definitions)")
    assert _picked(block, "behave") == {f"tests/behave/cache.feature:{n}" for n in heads}


def test_pyproject_selects_the_whole_unit_suite_as_a_named_fallback(maps: Maps) -> None:
    out = _plan(["pyproject.toml"], maps)

    assert "FALLBACK unit-suite: pyproject.toml (every test reads the project config)" in out
    assert "  1. pytest tests/unit -n auto -p no:randomly" in out.splitlines()


def test_an_absent_map_is_announced_and_the_selection_falls_back_to_the_marker(tmp_path: Path) -> None:
    absent_tests, absent_scenarios = tmp_path / "no-pytest.json", tmp_path / "no-behave.json"

    done = _select("plan", ["--files", REMOVAL], absent_tests, absent_scenarios)

    assert done.returncode == 0, done.stderr
    assert f"map absent: {absent_tests} — build it with: uv run poe test_map" in done.stdout
    assert f"map absent: {absent_scenarios} — build it with: uv run poe scenario_map" in done.stdout
    block = _block(done.stdout, REMOVAL)
    assert block[0].startswith("  rule 2 (subsystem marker)")
    assert _picked(block, "markers") == {"subsys_caching"}
    assert f"  FALLBACK behave-all: {REMOVAL} (behave map absent, so scenarios cannot be scoped)" in block


def test_a_document_reaches_no_test_and_the_plan_says_so(maps: Maps) -> None:
    out = _plan(["README.md"], maps)

    assert "no test reaches README.md" in out
    assert "no tests reach this diff; static legs only" in out
    assert "commands:" not in out


@pytest.mark.parametrize(
    ("file", "kind", "expected"),
    [
        ("tests/unit/test_cache.py", "pytest", {"tests/unit/test_cache.py"}),
        ("tests/behave/cache.feature", "behave", {"tests/behave/cache.feature"}),
        ("tests/unit/test_gone_for_good.py", "pytest", set()),
    ],
)
def test_a_test_file_or_feature_selects_itself_and_a_deleted_one_selects_nothing(
    maps: Maps, file: str, kind: str, expected: set[str]
) -> None:
    block = _block(_plan([file], maps), file)

    assert _picked(block, kind) == expected
    assert any("is deleted; nothing to run" in line for line in block) == (not expected)


def test_an_id_whose_test_file_is_gone_is_dropped_and_counted(maps: Maps) -> None:
    stale = "tests/unit/test_gone_for_good.py::test_x"
    maps.test.write_text(json.dumps(_rows({REMOVAL: (CACHE_ID, stale)})), encoding="utf-8")

    out = _plan([REMOVAL], maps)

    assert "dropped 1 pytest id(s) whose test file no longer exists" in out
    assert "@<argfile: 1 ids>" in out


@pytest.mark.parametrize(
    ("body", "cause"),
    [("{not json", "unreadable"), ('{"src/a.py": 3}', "malformed map")],
)
def test_an_unreadable_or_malformed_map_is_refused_naming_the_file(
    maps: Maps, tmp_path: Path, body: str, cause: str
) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text(body, encoding="utf-8")

    done = _select("plan", ["--files", REMOVAL], broken, maps.scenario)

    assert done.returncode == 2
    assert str(broken) in done.stderr
    assert cause in done.stderr


def test_a_git_failure_is_refused_naming_the_command(maps: Maps) -> None:
    done = _select("plan", ["--base", "no-such-ref-anywhere"], maps.test, maps.scenario)

    assert done.returncode == 2
    assert "git diff --name-only" in done.stderr


def _script_rooted_at(root: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """The selector module with its repository root pointed at `root`."""
    spec = importlib.util.spec_from_file_location("test_select_rooted", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "test_select_rooted", module)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ROOT", root)
    monkeypatch.chdir(root)
    return module


def test_a_root_without_the_backbone_falls_back_to_the_named_sets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    script = _script_rooted_at(tmp_path, monkeypatch)
    absent = ["--test-map", str(tmp_path / "no-pytest.json"), "--scenario-map", str(tmp_path / "no-behave.json")]

    code = script.main(["plan", "--files", REMOVAL, *absent])

    out = capsys.readouterr().out
    assert code == 0
    assert "backbone absent: .ails/backbone.yml — subsystem markers unavailable" in out
    assert f"  FALLBACK unit-suite: {REMOVAL} (no backbone subsystem covers it)" in out.splitlines()
    assert "subsys_" not in out


def test_a_present_but_malformed_backbone_is_still_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    backbone = tmp_path / ".ails" / "backbone.yml"
    backbone.parent.mkdir()
    backbone.write_text("subsystems: 3\n", encoding="utf-8")
    script = _script_rooted_at(tmp_path, monkeypatch)
    absent = ["--test-map", str(tmp_path / "no-pytest.json"), "--scenario-map", str(tmp_path / "no-behave.json")]

    code = script.main(["plan", "--files", REMOVAL, *absent])

    assert code == 2
    assert str(backbone) in capsys.readouterr().err


def _git(repo: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False, env=env)
    assert done.returncode == 0, done.stderr


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A real git repository holding one commit of four tracked files and nothing else changed."""
    work = tmp_path / "work"
    work.mkdir()
    _git(work, "init", "-q")
    for name in ("a.py", "b.py", "c.py", "d.py"):
        (work / name).write_text(f"{name}\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(
        work, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-qm", "x"
    )
    return work


def _change(repo: Path, kind: str) -> None:
    if kind == "modified":
        (repo / "a.py").write_text("changed\n", encoding="utf-8")
    elif kind == "staged":
        (repo / "b.py").write_text("changed\n", encoding="utf-8")
        _git(repo, "add", "b.py")
    elif kind == "renamed":
        _git(repo, "mv", "c.py", "c_new.py")
    elif kind == "deleted":
        (repo / "d.py").unlink()
    else:
        (repo / "new.py").write_text("new\n", encoding="utf-8")


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        ("modified", {"a.py"}),
        ("staged", {"b.py"}),
        ("renamed", {"c.py", "c_new.py"}),
        ("deleted", {"d.py"}),
        ("untracked", {"new.py"}),
    ],
)
def test_every_kind_of_change_in_a_real_repository_is_a_changed_file(
    repo: Path, monkeypatch: pytest.MonkeyPatch, kind: str, expected: set[str]
) -> None:
    """The git leg alone: each change kind reaches `changed_files` through its own git call, with no `--files`."""
    _change(repo, kind)
    script = _script_rooted_at(repo, monkeypatch)

    assert set(script.changed_files(repo, "HEAD", None)) == expected


def test_a_stale_function_id_in_a_live_file_widens_to_that_file_and_is_counted(maps: Maps) -> None:
    stale = "tests/unit/xray/test_xray_cost.py::test_removed_long_ago"
    maps.test.write_text(json.dumps(_rows({REMOVAL: (CACHE_ID, stale)})), encoding="utf-8")
    maps.test.with_suffix(".tests.json").write_text(json.dumps([CACHE_ID]), encoding="utf-8")

    out = _plan([REMOVAL], maps)

    assert "widened 1 pytest id(s) missing from the collected tests to their test file" in out
    assert "rebuild with: uv run poe test_map" in out
    assert "@<argfile: 2 ids>" in out


def test_narrowing_replaces_only_the_id_missing_from_the_collected_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    stale = "tests/unit/xray/test_xray_cost.py::test_removed_long_ago"
    script = _script_rooted_at(ROOT, monkeypatch)

    args, notes = script.narrow_pytest({stale, CACHE_ID}, set(), ROOT, frozenset({CACHE_ID}))

    assert args == sorted([CACHE_ID, "tests/unit/xray/test_xray_cost.py"])
    assert len(notes) == 1


def test_a_selection_of_ids_that_collects_nothing_fails_with_its_reason(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    script = _script_rooted_at(ROOT, monkeypatch)
    plan = script.Plan((), ("tests/unit/test_cache.py::test_removed_long_ago",), (), (), frozenset(), ())
    cmds = script.commands(plan, [], True)
    assert len(cmds) == 1

    code = script.run_command(cmds[0], ROOT)

    assert code != 0
    assert "collected no tests" in capsys.readouterr().err


def _select_from(cwd: Path, files: list[str], maps: Maps) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(SCRIPT), "plan", "--files", *files]
    cmd += ["--test-map", str(maps.test), "--scenario-map", str(maps.scenario)]
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False, timeout=300)


def test_a_relative_file_resolves_against_the_working_folder(maps: Maps) -> None:
    done = _select_from(ROOT / "tests", ["../pyproject.toml"], maps)

    assert done.returncode == 0, done.stderr
    assert "FALLBACK unit-suite: pyproject.toml" in done.stdout


def test_a_relative_file_outside_the_repository_is_refused(maps: Maps) -> None:
    done = _select_from(ROOT, ["../outside.py"], maps)

    assert done.returncode == 2
    assert "outside the repository" in done.stderr


def _first_collected_id(test_file: str) -> str:
    """The first node id pytest collects from `test_file` right now."""
    cmd = [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:randomly", test_file]
    done = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False, timeout=300)
    ids = [line for line in done.stdout.splitlines() if "::" in line and not line.startswith(" ")]
    assert ids, done.stdout[-500:]
    return ids[0]


@pytest.mark.slow
def test_run_drives_the_selected_ids_through_the_argfile_to_a_green_pytest(tmp_path: Path) -> None:
    graph_id = _first_collected_id("tests/unit/xray/test_xray_graph.py")
    test_map, scenario_map = tmp_path / "pytest.json", tmp_path / "behave.json"
    test_map.write_text(json.dumps(_rows({XRAY_GRAPH_DTO: (graph_id,)})), encoding="utf-8")
    scenario_map.write_text(json.dumps(_rows({REMOVAL: CACHE_SCENARIOS})), encoding="utf-8")

    done = _select("run", ["--files", XRAY_GRAPH_DTO], test_map, scenario_map)

    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-500:]
    assert "@<argfile: 1 ids>" in done.stdout
    assert "1 passed" in done.stdout
