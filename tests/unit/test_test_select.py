"""Unit tests for scripts/test_select.py (the change-scoped test selector), through its real `plan` and `run` entries.

No test reads this repository's `.ails/backbone.yml` (it is gitignored, so CI and a fresh worktree have none): the
tests over this repository's real test files load the script with a fixture backbone (`SUBSYSTEMS`, trimmed from
the real one) in place of the reader, and the rest build their own tree, backbone included, in a temp folder. The
coverage maps are written to a temp folder from real test ids and real feature lines:

- a source module with rows in the maps selects exactly the ids and scenarios its rows name;
- a JS asset under the x-ray bundle selects through the x-ray subsystem's Python modules;
- a step definition file selects the scenarios whose steps use its steps, and those of every step module that hands
  work to it through `context.execute_steps`, followed back through a chain of hand-offs;
- each shared file selects the named suite of every tier that can read it, and `run` runs each named suite;
- a change under `src/` or `framework/` runs the architecture floors as a named leg;
- an absent map is announced and the selection falls back to the subsystem marker and the static behave reach,
  whose exact scenario set reaches the run;
- a document reaches no test and the plan says so;
- an id whose test file is gone is dropped and counted;
- an unreadable or malformed map and a git failure are refused with exit 2 naming the cause;
- one `run` drives the selected ids through the argfile, and the floors leg, to a green pytest;
- without a behave map, a step module that hands work to another step through `context.execute_steps` reaches
  what that step's module reaches, followed through a chain of hand-offs, and a hand-off that resolves to no
  definition reaches every subsystem;
- an asset change does not select a scenario that reaches its subsystem only through the pure ring; a Python change
  does.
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
from typing import Any

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates, pytest.mark.module("scripts/test_select.py")]

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "test_select.py"

REMOVAL = "src/reporails_cli/core/cache/removal.py"
XRAY_COST = "src/reporails_cli/core/xray/cost.py"
XRAY_GRAPH_DTO = "src/reporails_cli/core/platform/dto/xray_graph.py"
XRAY_JS = "src/reporails_cli/bundled/xray/js/geometry.js"
# the two real backbone subsystems these tests touch, trimmed to the module paths the tests use
SUBSYSTEMS = {
    "caching": ("src/reporails_cli/core/cache",),
    "xray": ("src/reporails_cli/core/xray", "src/reporails_cli/bundled/xray", XRAY_GRAPH_DTO),
}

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
FLAGS = "-n auto -p no:randomly"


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


@pytest.fixture
def selector(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """The selector over this repository, with `SUBSYSTEMS` in place of the gitignored backbone and no tags."""
    script = _script_rooted_at(ROOT, monkeypatch)
    monkeypatch.setattr(script, "load_backbone_subsystems", lambda root: SUBSYSTEMS)
    monkeypatch.setattr(script, "all_records", lambda root: [])
    return script


@dataclass(frozen=True)
class Done:
    code: int
    out: str
    err: str


def _select(script: ModuleType, args: list[str], maps: Maps, capsys: pytest.CaptureFixture[str]) -> Done:
    code = script.main([*args, "--test-map", str(maps.test), "--scenario-map", str(maps.scenario)])
    captured = capsys.readouterr()
    return Done(code, captured.out, captured.err)


def _plan(script: ModuleType, files: list[str], maps: Maps, capsys: pytest.CaptureFixture[str]) -> str:
    done = _select(script, ["plan", "--files", *files], maps, capsys)
    assert done.code == 0, done.err
    return done.out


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


def _commands(out: str) -> list[str]:
    """The commands `run` would execute, as the plan numbers them."""
    lines = out.splitlines()
    listed = lines[lines.index("commands:") + 1 :] if "commands:" in lines else []
    return [line.split(". ", 1)[1] for line in listed if line.startswith("  ")]


def test_an_untagged_core_module_with_rows_selects_its_rows(
    selector: ModuleType, maps: Maps, capsys: pytest.CaptureFixture[str]
) -> None:
    """With no module tag the map rows are the edge; the subsystem marker only stands in where there are none."""
    block = _block(_plan(selector, [REMOVAL], maps, capsys), REMOVAL)

    assert block[0].startswith("  rule 3 (map rows)")
    assert _picked(block, "pytest") == {CACHE_ID}
    assert _picked(block, "markers") == set()
    assert _picked(block, "behave") == set(CACHE_SCENARIOS)
    assert not any("FALLBACK" in line for line in block)


def test_a_js_asset_under_the_xray_bundle_selects_through_the_xray_subsystem(
    selector: ModuleType, maps: Maps, capsys: pytest.CaptureFixture[str]
) -> None:
    block = _block(_plan(selector, [XRAY_JS], maps, capsys), XRAY_JS)

    assert block[0].startswith("  rule 3 (source asset)")
    assert _picked(block, "pytest") == {*COST_IDS, GRAPH_ID}
    assert _picked(block, "markers") == {"subsys_xray"}
    assert _picked(block, "behave") == set(OPEN_SCENARIOS)
    assert not any("FALLBACK" in line for line in block)


def test_a_step_definition_file_selects_the_scenarios_that_use_its_steps(
    selector: ModuleType, maps: Maps, capsys: pytest.CaptureFixture[str]
) -> None:
    steps = "tests/behave/steps/cache_steps.py"
    feature = ROOT / "tests/behave/cache.feature"
    heads = [
        n
        for n, text in enumerate(feature.read_text(encoding="utf-8").splitlines(), 1)
        if text.lstrip().startswith("Scenario:")
    ]
    assert heads

    block = _block(_plan(selector, [steps], maps, capsys), steps)

    assert block[0].startswith("  rule 6 (step definitions)")
    assert _picked(block, "behave") == {f"tests/behave/cache.feature:{n}" for n in heads}


EVERY_SUITE_COMMANDS = [
    f"pytest tests/unit {FLAGS}",
    f"pytest tests/integration {FLAGS}",
    f"pytest tests/smoke {FLAGS}",
    "python scripts/behave_parallel.py",
]
EVERY_SUITE = {"unit-suite", "integration-suite", "smoke-suite", "behave-all"}


@pytest.mark.parametrize(
    ("file", "fallbacks", "commands"),
    [
        pytest.param(
            "tests/integration/conftest.py",
            {"integration-suite"},
            [f"pytest tests/integration {FLAGS}"],
            id="integration-conftest",
        ),
        pytest.param(
            "tests/smoke/__init__.py", {"smoke-suite"}, [f"pytest tests/smoke {FLAGS}"], id="smoke-package-file"
        ),
        pytest.param("tests/fixtures/xray/view_folds.json", EVERY_SUITE, EVERY_SUITE_COMMANDS, id="fixture-data"),
        pytest.param("pyproject.toml", EVERY_SUITE, EVERY_SUITE_COMMANDS, id="pyproject"),
        pytest.param("uv.lock", EVERY_SUITE, EVERY_SUITE_COMMANDS, id="lock-file"),
        pytest.param(
            "tests/conftest.py",
            {"unit-suite", "integration-suite", "smoke-suite"},
            EVERY_SUITE_COMMANDS[:3],
            id="root-conftest",
        ),
        pytest.param(
            "tests/fake_models.py",
            {"unit-suite", "integration-suite", "smoke-suite"},
            EVERY_SUITE_COMMANDS[:3],
            id="root-test-helper",
        ),
    ],
)
def test_a_shared_file_selects_the_named_suite_of_every_tier_that_can_read_it(
    selector: ModuleType,
    maps: Maps,
    capsys: pytest.CaptureFixture[str],
    file: str,
    fallbacks: set[str],
    commands: list[str],
) -> None:
    out = _plan(selector, [file], maps, capsys)

    named = {line.split(":", 1)[0].removeprefix("  FALLBACK ") for line in _block(out, file) if "FALLBACK" in line}
    assert named == fallbacks
    assert _commands(out) == commands


@pytest.mark.parametrize(
    ("file", "commands"),
    [
        pytest.param(
            REMOVAL,
            [
                f"pytest tests/unit/architecture {FLAGS}",
                f"pytest @<argfile: 1 ids> {FLAGS}",
            ],
            id="source-module",
        ),
        pytest.param("framework/README.md", [f"pytest tests/unit/architecture {FLAGS}"], id="framework-file"),
    ],
)
def test_a_change_under_src_or_framework_runs_the_architecture_floors_as_a_named_leg(
    selector: ModuleType, maps: Maps, capsys: pytest.CaptureFixture[str], file: str, commands: list[str]
) -> None:
    out = _plan(selector, [file], maps, capsys)

    assert any(
        line.startswith("  LEG architecture-floors: pytest tests/unit/architecture") for line in out.splitlines()
    )
    run = _commands(out)
    assert run[: len(commands)] == commands
    # the scenario lines of this repository's feature files move as they are edited, so only the runner is fixed
    assert all(line.startswith("python scripts/behave_parallel.py") for line in run[len(commands) :])


def test_a_change_outside_src_and_framework_runs_no_floors_leg(
    selector: ModuleType, maps: Maps, capsys: pytest.CaptureFixture[str]
) -> None:
    out = _plan(selector, ["tests/unit/test_cache.py"], maps, capsys)

    assert "LEG architecture-floors" not in out
    assert _commands(out) == [f"pytest @<argfile: 1 ids> {FLAGS}"]


def test_a_document_reaches_no_test_and_the_plan_says_so(
    selector: ModuleType, maps: Maps, capsys: pytest.CaptureFixture[str]
) -> None:
    out = _plan(selector, ["README.md"], maps, capsys)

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
    selector: ModuleType, maps: Maps, capsys: pytest.CaptureFixture[str], file: str, kind: str, expected: set[str]
) -> None:
    block = _block(_plan(selector, [file], maps, capsys), file)

    assert _picked(block, kind) == expected
    assert any("is deleted; nothing to run" in line for line in block) == (not expected)


def test_an_id_whose_test_file_is_gone_is_dropped_and_counted(
    selector: ModuleType, maps: Maps, capsys: pytest.CaptureFixture[str]
) -> None:
    stale = "tests/unit/test_gone_for_good.py::test_x"
    maps.test.write_text(json.dumps(_rows({REMOVAL: (CACHE_ID, stale)})), encoding="utf-8")

    out = _plan(selector, [REMOVAL], maps, capsys)

    assert "dropped 1 pytest id(s) whose test file no longer exists" in out
    assert "@<argfile: 1 ids>" in out


@pytest.mark.parametrize(
    ("body", "cause"),
    [("{not json", "unreadable"), ('{"src/a.py": 3}', "malformed map")],
)
def test_an_unreadable_or_malformed_map_is_refused_naming_the_file(
    selector: ModuleType, maps: Maps, capsys: pytest.CaptureFixture[str], tmp_path: Path, body: str, cause: str
) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text(body, encoding="utf-8")

    done = _select(selector, ["plan", "--files", REMOVAL], Maps(broken, maps.scenario), capsys)

    assert done.code == 2
    assert str(broken) in done.err
    assert cause in done.err


def test_a_git_failure_is_refused_naming_the_command(
    selector: ModuleType, maps: Maps, capsys: pytest.CaptureFixture[str]
) -> None:
    done = _select(selector, ["plan", "--base", "no-such-ref-anywhere"], maps, capsys)

    assert done.code == 2
    assert "git diff --name-only" in done.err


def test_a_root_without_the_backbone_falls_back_to_the_named_sets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    script = _script_rooted_at(tmp_path, monkeypatch)
    absent = ["--test-map", str(tmp_path / "no-pytest.json"), "--scenario-map", str(tmp_path / "no-behave.json")]

    code = script.main(["plan", "--files", REMOVAL, *absent])

    out = capsys.readouterr().out
    assert code == 0
    assert "backbone absent: .ails/backbone.yml — subsystem markers unavailable" in out
    reason = "no module tag or backbone subsystem maps it"
    assert f"  FALLBACK reach-all: {REMOVAL} ({reason})" in out.splitlines()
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


def test_a_stale_function_id_in_a_live_file_widens_to_that_file_and_is_counted(
    selector: ModuleType, maps: Maps, capsys: pytest.CaptureFixture[str]
) -> None:
    stale = "tests/unit/xray/test_xray_cost.py::test_removed_long_ago"
    maps.test.write_text(json.dumps(_rows({REMOVAL: (CACHE_ID, stale)})), encoding="utf-8")
    maps.test.with_suffix(".tests.json").write_text(json.dumps([CACHE_ID]), encoding="utf-8")

    out = _plan(selector, [REMOVAL], maps, capsys)

    assert "widened 1 pytest id(s) missing from the collected tests to their test file" in out
    assert "rebuild with: uv run poe test_map" in out
    assert "@<argfile: 2 ids>" in out


def test_narrowing_replaces_only_the_id_missing_from_the_collected_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    stale = "tests/unit/xray/test_xray_cost.py::test_removed_long_ago"
    script = _script_rooted_at(ROOT, monkeypatch)

    args, notes = script.narrow_pytest({stale, CACHE_ID}, (), ROOT, frozenset({CACHE_ID}))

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


def test_a_relative_file_resolves_against_the_working_folder(
    selector: ModuleType, maps: Maps, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(ROOT / "tests")

    out = _plan(selector, ["../pyproject.toml"], maps, capsys)

    assert "FALLBACK unit-suite: pyproject.toml" in out


def test_a_relative_file_outside_the_repository_is_refused(
    selector: ModuleType, maps: Maps, capsys: pytest.CaptureFixture[str]
) -> None:
    done = _select(selector, ["plan", "--files", "../outside.py"], maps, capsys)

    assert done.code == 2
    assert "outside the repository" in done.err


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


TINY = "src/reporails_cli/core/tiny/mod.py"
TINY_ID = "tests/unit/test_tiny.py::test_tiny_adds"
RUN_TREE = {
    ".ails/backbone.yml": "subsystems:\n  tiny:\n    modules:\n      - src/reporails_cli/core/tiny\n",
    TINY: "VALUE = 1\n",
    "tests/unit/test_tiny.py": "def test_tiny_adds():\n    assert 1 + 1 == 2\n",
    "tests/unit/architecture/test_floor.py": "def test_floor_holds():\n    assert 2 > 1\n",
}


@pytest.mark.slow
def test_run_drives_the_selected_ids_and_the_floors_leg_to_a_green_pytest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    tree = tmp_path / "tree"
    _write(tree, RUN_TREE)
    test_map, scenario_map = tmp_path / "pytest.json", tmp_path / "behave.json"
    test_map.write_text(json.dumps(_rows({TINY: (TINY_ID,)})), encoding="utf-8")
    scenario_map.write_text(json.dumps(_rows({"src/reporails_cli/core/other.py": ("x.feature:3",)})), encoding="utf-8")
    script = _script_rooted_at(tree, monkeypatch)

    code = script.main(["run", "--files", TINY, "--test-map", str(test_map), "--scenario-map", str(scenario_map)])

    out = capfd.readouterr().out
    assert code == 0, out[-2000:]
    assert f"$ pytest tests/unit/architecture {FLAGS}" in out.splitlines()
    assert f"$ pytest @<argfile: 1 ids> {FLAGS}" in out.splitlines()
    assert out.count("1 passed") == 2


# --- the static behave reach (no behave map) ---------------------------------------------------

ALPHA_PAGE = "src/reporails_cli/bundled/alpha/page.js"
ALPHA_STEPS = "tests/behave/steps/alpha_steps.py"
BETA_ASSET = "src/reporails_cli/core/beta/data.json"
BETA_STEPS = "tests/behave/steps/beta_steps.py"
GAMMA_ASSET = "src/reporails_cli/core/gamma/data.json"
ALPHA_FEATURE = "tests/behave/alpha.feature:3"
BETA_FEATURE = "tests/behave/beta.feature:3"
DELTA_FEATURE = "tests/behave/delta.feature:3"
USAGE = """\
@given('an alpha project')  # tests/behave/steps/alpha_steps.py:10
    Given an alpha project  # tests/behave/alpha.feature:4

@when('I open the alpha page')  # tests/behave/steps/alpha_steps.py:15
    When I open the alpha page  # tests/behave/alpha.feature:5

@when('I run "{command}"')  # tests/behave/steps/beta_steps.py:8
    When I run "ails beta"  # tests/behave/beta.feature:4
"""
DELTA_USAGE = USAGE + (
    "@when('I run \"{command}\"')  # tests/behave/steps/beta_steps.py:8\n"
    '    When I run "ails frobnicate"  # tests/behave/delta.feature:4\n'
)
FILES = {
    # a trimmed `xray_steps.py`: imports a `bundled` helper, launches the binary with a literal subcommand
    ALPHA_STEPS: (
        "import subprocess\n"
        "from behave import given, when\n"
        "from support import AILS_BIN, build_project\n"
        "from reporails_cli.bundled import get_alpha_path\n\n\n"
        "@given('an alpha project')\n"
        "def step_project(context):\n    context.project = build_project(context.tmpdir)\n\n\n"
        "@when('I open the alpha page')\n"
        "def step_open(context):\n"
        '    context.result = subprocess.run([str(AILS_BIN), "alpha", "--no-open"], cwd=context.project)\n'
    ),
    # a trimmed `check_steps.py`: the subcommand comes from the feature text, not from the module
    BETA_STEPS: (
        "from behave import when\n"
        "from support import run_ails\n\n\n"
        "@when('I run \"{command}\"')\n"
        "def step_run(context, command):\n"
        "    parts = command.split()\n"
        "    context.result = run_ails(context.project, *parts[1:], home=context.home)\n"
    ),
    # the module that owns the launchers: naming them here is not a launch
    "tests/behave/support.py": (
        "import shutil\n\nAILS_BIN = shutil.which('ails')\n\n\n"
        "def run_ails(project, *args, home):\n    return None\n\n\n"
        "def build_project(root):\n    return root\n"
    ),
    "tests/behave/alpha.feature": (
        "Feature: Alpha\n\n  Scenario: the alpha page opens\n"
        "    Given an alpha project\n    When I open the alpha page\n"
    ),
    "tests/behave/beta.feature": 'Feature: Beta\n\n  Scenario: beta runs\n    When I run "ails beta"\n',
    "src/reporails_cli/__init__.py": "",
    "src/reporails_cli/bundled/__init__.py": "def get_alpha_path():\n    return None\n",
    "src/reporails_cli/bundled/alpha/page.js": "// alpha page\n",
    "src/reporails_cli/core/__init__.py": "",
    "src/reporails_cli/core/alpha/__init__.py": "",
    "src/reporails_cli/core/alpha/work.py": "VALUE = 1\n",
    "src/reporails_cli/core/beta/__init__.py": "",
    "src/reporails_cli/core/beta/other.py": "VALUE = 2\n",
    "src/reporails_cli/core/gamma/__init__.py": "",
    "src/reporails_cli/core/gamma/lonely.py": "VALUE = 3\n",
    BETA_ASSET: "{}\n",
    GAMMA_ASSET: "{}\n",
    "src/reporails_cli/interfaces/__init__.py": "",
    "src/reporails_cli/interfaces/cli/__init__.py": "",
    "src/reporails_cli/interfaces/cli/alpha_command.py": (
        "import typer\n\nfrom reporails_cli.core.alpha.work import VALUE\n\napp = typer.Typer()\n\n\n"
        '@app.command("alpha")\ndef alpha() -> None:\n    print(VALUE)\n'
    ),
    "src/reporails_cli/interfaces/cli/beta_command.py": (
        "import typer\n\nfrom reporails_cli.core.beta.other import VALUE\n\napp = typer.Typer()\n\n\n"
        '@app.command("beta")\ndef beta() -> None:\n    print(VALUE)\n'
    ),
    "src/reporails_cli/interfaces/cli/main.py": (
        "from reporails_cli.interfaces.cli import alpha_command, beta_command\n\n"
        "COMMANDS = (alpha_command, beta_command)\n"
    ),
    ".ails/backbone.yml": (
        "subsystems:\n"
        "  alpha:\n    modules:\n      - src/reporails_cli/core/alpha\n      - src/reporails_cli/bundled/alpha\n"
        "      - src/reporails_cli/interfaces/cli/alpha_command.py\n"
        "  beta:\n    modules:\n      - src/reporails_cli/core/beta\n"
        "      - src/reporails_cli/interfaces/cli/beta_command.py\n"
        "  gamma:\n    modules:\n      - src/reporails_cli/core/gamma\n"
    ),
}


class _FixedUsage:
    """The `UsageIndex` interface over a recorded `behave -f steps.usage` text, so no behave run is needed."""

    def __init__(self, script: ModuleType, text: str) -> None:
        self._usage = script.parse_usage(text)

    def all(self) -> dict[str, list[tuple[str, int]]]:
        return self._usage.uses

    def uses(self, steps_file: str) -> list[tuple[str, int]]:
        return self._usage.uses.get(steps_file, [])

    def definitions(self) -> tuple[Any, ...]:
        return self._usage.definitions


@dataclass(frozen=True)
class Fixture:
    script: ModuleType
    root: Path

    def inputs(
        self,
        scenarios: dict[str, frozenset[str]] | None = None,
        usage_text: str = USAGE,
        tests: dict[str, frozenset[str]] | None = None,
        markers: frozenset[str] = frozenset(),
    ) -> Any:
        subsystems = self.script.load_backbone_subsystems(self.root)
        usage = _FixedUsage(self.script, usage_text)
        handoffs = self.script.Handoffs(self.root, usage)
        reach = self.script.StaticReach(self.root, usage, subsystems, handoffs)
        importers = self.script.TestImporters(self.root)
        tags = self.script.TagIndex(self.root)
        dependents = self.script.Dependents(self.root, subsystems)
        return self.script.Inputs(
            self.root, tests, scenarios, subsystems, markers, usage, handoffs, reach, importers, tags, dependents
        )


@pytest.fixture
def tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Fixture:
    _write(tmp_path, FILES)
    return Fixture(_script_rooted_at(tmp_path, monkeypatch), tmp_path)


def test_an_absent_map_is_announced_and_the_selection_falls_back_to_the_marker_and_the_static_reach(
    tree: Fixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tree.script
    monkeypatch.setattr(script, "UsageIndex", lambda root: _FixedUsage(script, USAGE))
    monkeypatch.setattr(script, "registered_subsystem_markers", lambda root: frozenset({"subsys_beta"}))
    absent_tests, absent_scenarios = tree.root / "no-pytest.json", tree.root / "no-behave.json"
    args, extra = script.parse_args(
        ["plan", "--files", BETA_ASSET, "--test-map", str(absent_tests), "--scenario-map", str(absent_scenarios)]
    )

    lines, cmds = script.select(args, extra)

    out = "\n".join(lines)
    assert "map absent: no-pytest.json — build it with: uv run poe test_map" in lines
    assert "map absent: no-behave.json — build it with: uv run poe scenario_map" in lines
    block = _block(out, BETA_ASSET)
    assert block[0].startswith("  rule 3 (source asset)")
    assert _picked(block, "markers") == {"subsys_beta"}
    assert "FALLBACK" not in out
    assert any(line.startswith("static behave reach: 2 scenarios, 2 step modules, ") for line in lines)
    behave = [cmd for cmd in cmds if cmd.display.startswith("python scripts/behave_parallel.py")]
    assert len(behave) == 1
    assert behave[0].argv[2:] == (BETA_FEATURE,)
    assert ALPHA_FEATURE not in behave[0].argv


def test_without_a_behave_map_an_asset_selects_only_the_scenarios_whose_steps_reach_its_subsystem(
    tree: Fixture,
) -> None:
    inp = tree.inputs()

    decision = tree.script.decide(ALPHA_PAGE, inp)

    assert decision.behave == {ALPHA_FEATURE}
    assert "behave-all" not in {name for name, _ in decision.fallbacks}
    assert inp.reach.header().startswith("static behave reach: 2 scenarios, 2 step modules, ")


def test_a_scenario_that_reaches_only_another_subsystem_is_not_selected(tree: Fixture) -> None:
    decision = tree.script.decide(BETA_ASSET, tree.inputs())

    assert decision.behave == {BETA_FEATURE}
    assert ALPHA_FEATURE not in decision.behave


def test_a_subsystem_no_scenario_reaches_selects_every_feature_and_says_why(tree: Fixture) -> None:
    decision = tree.script.decide(GAMMA_ASSET, tree.inputs())

    behave_all = [reason for name, reason in decision.fallbacks if name == "behave-all"]
    assert len(behave_all) == 1
    assert "no scenario statically reaches gamma" in behave_all[0]
    assert not decision.behave


def test_a_launch_with_no_subcommand_to_resolve_is_selected_for_every_change_and_counted(tree: Fixture) -> None:
    delta = 'Feature: Delta\n\n  Scenario: an unknown subcommand\n    When I run "ails frobnicate"\n'
    (tree.root / "tests/behave/delta.feature").write_text(delta, encoding="utf-8")

    decision = tree.script.decide(BETA_ASSET, tree.inputs(usage_text=DELTA_USAGE))

    assert decision.behave == {BETA_FEATURE, DELTA_FEATURE}
    assert any("1 scenario(s) launch ails with no subcommand to resolve" in note for note in decision.notes)


def test_with_a_behave_map_the_map_selects_and_the_static_reach_is_not_built(tree: Fixture) -> None:
    mapped = {"src/reporails_cli/core/alpha/work.py": frozenset({BETA_FEATURE})}
    inp = tree.inputs(mapped)

    decision = tree.script.decide(ALPHA_PAGE, inp)

    assert decision.behave == {BETA_FEATURE}
    assert inp.reach.header() is None


def test_a_root_test_helper_selects_what_the_behave_files_naming_a_helper_that_imports_it_reach(
    tree: Fixture,
) -> None:
    alpha_steps = tree.root / ALPHA_STEPS
    alpha_steps.write_text("from outer import WRAPPED\n" + alpha_steps.read_text(encoding="utf-8"), encoding="utf-8")
    _write(tree.root, {"tests/inner.py": "VALUE = 1\n", "tests/outer.py": "from tests.inner import VALUE as WRAPPED\n"})

    decision = tree.script.decide("tests/inner.py", tree.inputs())

    assert {name for name, _ in decision.fallbacks} == {"unit-suite", "integration-suite", "smoke-suite"}
    assert decision.behave == {ALPHA_FEATURE}


ZETA_FEATURE = "tests/behave/zeta.feature:3"
ZETA_STEPS_FILE = "tests/behave/steps/zeta_steps.py"
# a trimmed `xray_scale_steps.py`: no `reporails_cli` import, no launch; it hands its work to a step another
# module defines through `context.execute_steps`, with an f-string hole for the generated view name
ZETA_STEPS = (
    "import os\nimport tempfile\nfrom pathlib import Path\n\nfrom behave import given\n\n\n"
    "@given('the alpha page is served over a synthetic view')\n"
    "def step_serve(context):\n"
    '    path = Path(tempfile.gettempdir()) / f"alpha_{{os.getpid()}}.json"\n'
    "    context.execute_steps({call})\n"
)
ZETA_FILES = {
    "tests/behave/zeta.feature": (
        "Feature: Zeta\n\n  Scenario: the alpha page holds a synthetic view\n"
        "    Given the alpha page is served over a synthetic view\n"
    ),
}
# the delegated step: defined in the launching module, used by no feature, so the dry run lists it as unused
ALPHA_VIEW_STEP = (
    "\n\n@given('the alpha page is served over the \"{name}\" view')\n"
    "def step_serve_view(context, name):\n"
    '    context.result = subprocess.run([str(AILS_BIN), "alpha", "--view", name], cwd=context.project)\n'
)
ZETA_USAGE = USAGE + (
    "\n@given('the alpha page is served over a synthetic view')  # tests/behave/steps/zeta_steps.py:8\n"
    "    Given the alpha page is served over a synthetic view  # tests/behave/zeta.feature:4\n"
    "\nUNUSED STEP DEFINITIONS[1]:\n"
    "  @given('the alpha page is served over the \"{name}\" view')  # tests/behave/steps/alpha_steps.py:20\n"
)
ZETA_TO_ALPHA = "f'Given the alpha page is served over the \"{str(path)[:-5]}\" view'"


def _zeta(tree: Fixture, call: str, usage: str = ZETA_USAGE) -> Any:
    """The fixture tree plus the zeta scenario, whose step module calls `context.execute_steps(<call>)`."""
    alpha_steps = tree.root / ALPHA_STEPS
    _write(tree.root, {**ZETA_FILES, ZETA_STEPS_FILE: ZETA_STEPS.format(call=call)})
    alpha_steps.write_text(alpha_steps.read_text(encoding="utf-8") + ALPHA_VIEW_STEP, encoding="utf-8")
    return tree.inputs(usage_text=usage)


def test_a_step_module_that_hands_work_to_a_launching_step_reaches_what_that_step_reaches(tree: Fixture) -> None:
    inp = _zeta(tree, ZETA_TO_ALPHA)

    asset = tree.script.decide(ALPHA_PAGE, inp)
    other = tree.script.decide(BETA_ASSET, inp)

    assert asset.behave == {ALPHA_FEATURE, ZETA_FEATURE}
    assert other.behave == {BETA_FEATURE}
    assert not any("matches no step definition" in note for note in (*asset.notes, *other.notes))


def test_a_changed_steps_file_selects_the_scenarios_of_a_step_module_that_hands_work_to_it(tree: Fixture) -> None:
    inp = _zeta(tree, ZETA_TO_ALPHA)

    decision = tree.script.decide(ALPHA_STEPS, inp)

    assert decision.rule == "6 (step definitions)"
    assert decision.behave == {ALPHA_FEATURE, ZETA_FEATURE}


# a relay between zeta and the launching step: zeta hands off to the relay's step, which hands off to alpha's
RELAY_STEPS = (
    "from behave import given\n\n\n"
    "@given('the relay serves the alpha view')\n"
    "def step_relay(context):\n"
    "    context.execute_steps('Given the alpha page is served over the \"relay\" view')\n"
)
RELAY_USAGE = ZETA_USAGE + "  @given('the relay serves the alpha view')  # tests/behave/steps/relay_steps.py:4\n"


def test_a_chain_of_two_hand_offs_is_followed_to_the_launching_step_and_back(tree: Fixture) -> None:
    _write(tree.root, {"tests/behave/steps/relay_steps.py": RELAY_STEPS})
    inp = _zeta(tree, "'Given the relay serves the alpha view'", RELAY_USAGE)

    asset = tree.script.decide(ALPHA_PAGE, inp)
    steps = tree.script.decide(ALPHA_STEPS, inp)

    assert asset.behave == {ALPHA_FEATURE, ZETA_FEATURE}
    assert steps.behave == {ALPHA_FEATURE, ZETA_FEATURE}


UNRESOLVED_CALLS = [
    pytest.param("'Given no step definition reads this text'", id="text-matching-no-definition"),
    pytest.param("path.read_text()", id="text-not-written-in-the-module"),
]


@pytest.mark.parametrize("call", UNRESOLVED_CALLS)
def test_a_step_text_handed_off_that_resolves_to_no_definition_reaches_every_subsystem(
    tree: Fixture, call: str
) -> None:
    inp = _zeta(tree, call)

    decision = tree.script.decide(GAMMA_ASSET, inp)

    assert decision.behave == {ZETA_FEATURE}
    assert "behave-all" not in {name for name, _ in decision.fallbacks}
    assert any(
        "1 scenario(s) hand work to a step text that matches no step definition, selected for every change" in note
        for note in decision.notes
    )


@pytest.mark.parametrize("call", UNRESOLVED_CALLS)
def test_a_step_module_with_an_unresolved_hand_off_is_selected_for_every_steps_change(tree: Fixture, call: str) -> None:
    inp = _zeta(tree, call)

    decision = tree.script.decide(BETA_STEPS, inp)

    assert decision.behave == {BETA_FEATURE, ZETA_FEATURE}
    assert any(note.startswith("1 step module(s) hand work to a step text") for note in decision.notes)


EPSILON_FEATURE = "tests/behave/epsilon.feature:3"
ALPHA_RECORD = "src/reporails_cli/core/platform/dto/alpha_record.py"
EPSILON_USAGE = USAGE + (
    "\n@given('an epsilon record')  # tests/behave/steps/epsilon_steps.py:6\n"
    "    Given an epsilon record  # tests/behave/epsilon.feature:4\n"
)


def test_a_scenario_reaching_a_subsystem_only_through_its_pure_ring_record_is_not_selected_by_an_asset(
    tree: Fixture,
) -> None:
    backbone = tree.root / ".ails/backbone.yml"
    listed = "      - src/reporails_cli/core/alpha\n"
    _write(
        tree.root,
        {
            "src/reporails_cli/core/platform/__init__.py": "",
            "src/reporails_cli/core/platform/dto/__init__.py": "",
            ALPHA_RECORD: "RECORD = 1\n",
            "tests/behave/steps/epsilon_steps.py": (
                "from behave import given\n\nfrom reporails_cli.core.platform.dto.alpha_record import RECORD\n\n\n"
                "@given('an epsilon record')\ndef step_record(context):\n    context.record = RECORD\n"
            ),
            "tests/behave/epsilon.feature": "Feature: Epsilon\n\n  Scenario: a record\n    Given an epsilon record\n",
            ".ails/backbone.yml": backbone.read_text(encoding="utf-8").replace(
                listed, f"{listed}      - {ALPHA_RECORD}\n"
            ),
        },
    )

    decision = tree.script.decide(ALPHA_PAGE, tree.inputs(usage_text=EPSILON_USAGE))

    assert ALPHA_FEATURE in decision.behave
    assert EPSILON_FEATURE not in decision.behave


# --- every rule selects the union of its edges --------------------------------------------------

ROW_ID = "tests/unit/test_record_rows.py::test_record_is_read"
COMPOSITION_TEST = "tests/unit/xray/test_record_composition.py"
# a trimmed `test_xray_composition.py`: it imports names from the dto module, so its import-time lines (a constant,
# a `Literal`) run when the test is collected and no map row records them
COMPOSITION_IMPORTS = [
    pytest.param("from reporails_cli.core.platform.dto.alpha_record import RECORD\n", id="from-module-import-name"),
    pytest.param("from reporails_cli.core.platform.dto import alpha_record\n", id="from-package-import-module"),
    pytest.param("import reporails_cli.core.platform.dto.alpha_record\n", id="import-module"),
]


@pytest.mark.parametrize("line", COMPOSITION_IMPORTS)
def test_a_source_module_with_rows_also_selects_every_test_file_that_imports_it(tree: Fixture, line: str) -> None:
    _write(
        tree.root,
        {
            "src/reporails_cli/core/platform/__init__.py": "",
            "src/reporails_cli/core/platform/dto/__init__.py": "",
            ALPHA_RECORD: 'WHOLE_FILE_KINDS = frozenset({"file"})\nRECORD = 1\n',
            COMPOSITION_TEST: f"{line}\n\ndef test_composes():\n    assert True\n",
            # imports a sibling module only: the changed module does not reach it
            "tests/unit/test_alpha_work.py": (
                "from reporails_cli.core.alpha.work import VALUE\n\n\ndef test_value():\n    assert VALUE == 1\n"
            ),
        },
    )
    rows = {ALPHA_RECORD: frozenset({ROW_ID})}

    decision = tree.script.decide(ALPHA_RECORD, tree.inputs(tests=rows))

    assert decision.rule == "3 (map rows)"
    assert decision.pytest == {ROW_ID, COMPOSITION_TEST}
    assert "unit-suite" not in {name for name, _ in decision.fallbacks}


A11Y_HELPER = "tests/behave/alpha_a11y.mjs"
A11Y_FEATURE = "tests/behave/alpha_a11y.feature"
# trimmed from `xray_a11y.mjs`, `xray_a11y.feature`, `steps/xray_a11y_steps.py` (runs the helper) and
# `steps/xray_fix_steps.py` (imports `_a11y` from it inside a step another feature uses)
A11Y_FILES = {
    A11Y_HELPER: "// usage: node alpha_a11y.mjs <page-url> <mode>\n",
    A11Y_FEATURE: (
        "Feature: Alpha a11y\n\n  Scenario: the alpha page is legible\n    Then the alpha page measures legible\n"
    ),
    "tests/behave/steps/alpha_a11y_steps.py": (
        "import subprocess\nfrom pathlib import Path\n\nfrom behave import then\n\n"
        'SCRIPT = Path(__file__).resolve().parents[1] / "alpha_a11y.mjs"\n\n\n'
        "def _a11y(context, mode):\n"
        '    return subprocess.run(["node", str(SCRIPT), context.url, mode], check=False)\n\n\n'
        "@then('the alpha page measures legible')\n"
        "def step_legible(context):\n"
        '    _a11y(context, "legible")\n'
    ),
}
A11Y_USAGE = USAGE + (
    "\n@then('the alpha page measures legible')  # tests/behave/steps/alpha_a11y_steps.py:12\n"
    "    Then the alpha page measures legible  # tests/behave/alpha_a11y.feature:4\n"
)
BETA_USES_A11Y = (
    "\n\n@when('the beta page keeps its hit areas')\n"
    "def step_hit_areas(context):\n"
    "    from steps.alpha_a11y_steps import _a11y\n\n"
    '    _a11y(context, "hit-areas")\n'
)


def _a11y(tree: Fixture) -> Any:
    """The fixture tree plus a helper with a sibling feature whose step module another step module imports."""
    _write(tree.root, A11Y_FILES)
    beta_steps = tree.root / BETA_STEPS
    beta_steps.write_text(beta_steps.read_text(encoding="utf-8") + BETA_USES_A11Y, encoding="utf-8")
    return tree.inputs(usage_text=A11Y_USAGE)


def test_a_helper_with_a_sibling_feature_also_selects_what_the_files_naming_it_reach(tree: Fixture) -> None:
    decision = tree.script.decide(A11Y_HELPER, _a11y(tree))

    assert decision.behave == {A11Y_FEATURE, f"{A11Y_FEATURE}:3", BETA_FEATURE}
    assert not decision.fallbacks


def test_a_helper_block_is_headed_by_the_helper_not_its_sibling_feature(tree: Fixture) -> None:
    decision = tree.script.decide(A11Y_HELPER, _a11y(tree))

    assert decision.file == A11Y_HELPER
    assert decision.rule == "7 (behave helper)"


def test_a_script_named_by_a_conftest_selects_that_tier_suite_with_the_test_files_naming_it(tree: Fixture) -> None:
    """Trimmed from `scripts/call_shape.py`, which `tests/unit/architecture/conftest.py` imports."""
    _write(
        tree.root,
        {
            "scripts/shape_probe.py": "def shape():\n    return 1\n",
            "tests/unit/architecture/conftest.py": "from shape_probe import shape\n",
            "tests/unit/test_shape_probe.py": (
                "from shape_probe import shape\n\n\ndef test_shape():\n    assert shape()\n"
            ),
        },
    )

    decision = tree.script.decide("scripts/shape_probe.py", tree.inputs())

    assert decision.rule == "11 (script)"
    assert decision.pytest == {"tests/unit/test_shape_probe.py"}
    assert {name for name, _ in decision.fallbacks} == {"unit-suite"}


def test_a_shared_unit_helper_also_selects_what_the_behave_files_naming_it_reach(tree: Fixture) -> None:
    alpha_steps = tree.root / ALPHA_STEPS
    alpha_steps.write_text(
        "from tests.unit.shared_args import ARGS\n" + alpha_steps.read_text(encoding="utf-8"), encoding="utf-8"
    )
    _write(tree.root, {"tests/unit/shared_args.py": "ARGS = ()\n"})

    decision = tree.script.decide("tests/unit/shared_args.py", tree.inputs())

    assert {name for name, _ in decision.fallbacks} == {"unit-suite"}
    assert decision.behave == {ALPHA_FEATURE}


# --- module tags and subsystem tags ---------------------------------------------------------------

ALPHA_WORK = "src/reporails_cli/core/alpha/work.py"
BETA_OTHER = "src/reporails_cli/core/beta/other.py"
ALPHA_EXTRA = "src/reporails_cli/core/alpha/extra.py"
ORPHAN = "src/reporails_cli/core/orphan/thing.py"
ALPHA_PORT = "src/reporails_cli/core/platform/contract/alpha_port.py"
TAGGED_TEST = "tests/unit/test_alpha_tagged.py"
TWO_MODULE_TEST = "tests/unit/test_alpha_beta_pair.py"
PORT_TEST = "tests/unit/test_alpha_port.py"
MODULE_MARK = "@pytest.mark.module({})"
TAG_FILES = {
    TAGGED_TEST: (
        "import pytest\n\n\n"
        f"{MODULE_MARK.format(repr(ALPHA_WORK))}\ndef test_guards_work():\n    assert True\n\n\n"
        f"{MODULE_MARK.format(repr(BETA_OTHER))}\ndef test_guards_other():\n    assert True\n"
    ),
    TWO_MODULE_TEST: (
        "import pytest\n\n\n"
        f"{MODULE_MARK.format(f'{ALPHA_WORK!r}, {BETA_OTHER!r}')}\ndef test_guards_both():\n    assert True\n"
    ),
    "tests/behave/alpha_tagged.feature": (
        f"Feature: Tagged\n\n  @module:{ALPHA_WORK}\n  Scenario: guards work\n    Given an alpha project\n\n"
        f"  @module:{BETA_OTHER}\n  Scenario: guards other\n    Given an alpha project\n"
    ),
    "tests/behave/alpha_wide.feature": (
        "Feature: Wide\n\n  @subsys_alpha\n  Scenario: anything alpha\n    Given an alpha project\n"
    ),
    ALPHA_EXTRA: "VALUE = 4\n",
    ORPHAN: "VALUE = 5\n",
    "src/reporails_cli/core/orphan/__init__.py": "",
}
TAGGED_SCENARIO = "tests/behave/alpha_tagged.feature:4"
OTHER_SCENARIO = "tests/behave/alpha_tagged.feature:8"
WIDE_SCENARIO = "tests/behave/alpha_wide.feature:4"


def test_a_tagged_module_selects_only_what_is_tagged_with_it_not_its_whole_subsystem(tree: Fixture) -> None:
    _write(tree.root, TAG_FILES)

    decision = tree.script.decide(ALPHA_WORK, tree.inputs(markers=frozenset({"subsys_alpha"})))

    assert decision.rule == "1 (module tags)"
    assert decision.pytest == {f"{TAGGED_TEST}::test_guards_work", TWO_MODULE_TEST}
    assert decision.behave == {TAGGED_SCENARIO}
    assert WIDE_SCENARIO not in decision.behave
    assert not decision.markers
    assert not decision.fallbacks


@pytest.mark.parametrize("changed", [ALPHA_WORK, BETA_OTHER])
def test_a_test_tagged_with_two_modules_is_selected_by_a_change_to_either(tree: Fixture, changed: str) -> None:
    _write(tree.root, TAG_FILES)

    decision = tree.script.decide(changed, tree.inputs())

    assert TWO_MODULE_TEST in decision.pytest


def test_a_tagged_shared_layer_file_also_selects_the_subsystems_that_import_it(tree: Fixture) -> None:
    importer = "from reporails_cli.core.platform.contract.alpha_port import PORT\n\nVALUE = PORT\n"
    _write(
        tree.root,
        {
            "src/reporails_cli/core/platform/__init__.py": "",
            "src/reporails_cli/core/platform/contract/__init__.py": "",
            ALPHA_PORT: "PORT = 1\n",
            ALPHA_WORK: importer,
            BETA_OTHER: importer,
            PORT_TEST: (
                f"import pytest\n\n\n{MODULE_MARK.format(repr(ALPHA_PORT))}\ndef test_port():\n    assert True\n"
            ),
            "tests/behave/beta_wide.feature": (
                "Feature: Beta wide\n\n  @subsys_beta\n  Scenario: anything beta\n    Given an alpha project\n"
            ),
        },
    )
    markers = frozenset({"subsys_alpha", "subsys_beta", "subsys_gamma"})

    decision = tree.script.decide(ALPHA_PORT, tree.inputs(markers=markers))

    assert decision.pytest == {PORT_TEST}
    assert decision.markers == {"subsys_alpha", "subsys_beta"}
    assert decision.behave == {"tests/behave/beta_wide.feature:4"}
    assert any("alpha, beta" in note for note in decision.notes)


def test_an_untagged_module_widens_to_the_marker_and_scenarios_of_its_subsystem(tree: Fixture) -> None:
    _write(tree.root, TAG_FILES)

    decision = tree.script.decide(ALPHA_EXTRA, tree.inputs(markers=frozenset({"subsys_alpha"})))

    assert decision.rule == "3 (subsystem marker)"
    assert decision.markers == {"subsys_alpha"}
    assert decision.behave == {WIDE_SCENARIO}
    assert not decision.fallbacks


def test_a_module_no_subsystem_covers_prints_the_reach_all_fallback_and_runs_every_suite(tree: Fixture) -> None:
    _write(tree.root, TAG_FILES)

    decision = tree.script.decide(ORPHAN, tree.inputs())
    plan = tree.script.build_plan([decision], tree.root)
    lines = tree.script.render(plan, tree.script.commands(plan, [], argfile=True))

    reason = "no module tag or backbone subsystem maps it"
    assert f"  FALLBACK reach-all: {ORPHAN} ({reason})" in lines
    assert {"unit-suite", "integration-suite", "smoke-suite", "behave-all"} <= plan.fallbacks
    assert "python scripts/behave_parallel.py" in {cmd.display for cmd in tree.script.commands(plan, [], True)}
