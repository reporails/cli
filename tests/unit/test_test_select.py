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
    other_runs = [line for line in run[len(commands) :] if not line.startswith("python scripts/behave_parallel.py")]
    assert other_runs == []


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

# The tree below is trimmed from this repo: the `xray`, `map` and `gates` entries of `.ails/backbone.yml`, the
# features `xray.feature`, `check.feature` and `login.feature` (tag lines dropped), and the step modules
# `xray_steps.py`, `check_steps.py` and `login_steps.py`.
XRAY_PAGE = "src/reporails_cli/bundled/xray/js/api.js"
XRAY_STEPS = "tests/behave/steps/xray_steps.py"
CHECK_STEPS = "tests/behave/steps/check_steps.py"
LOGIN_STEPS = "tests/behave/steps/login_steps.py"
# the two real bundled data files no real subsystem lists; the tree's backbone lists them under `map` and `gates`
MAP_ASSET = "src/reporails_cli/bundled/lexicon/markdown_tokens.yml"
GATES_ASSET = "src/reporails_cli/bundled/prices/claude.yml"
XRAY_FEATURE = "tests/behave/xray.feature:3"
CHECK_FEATURE = "tests/behave/check.feature:3"
LOGIN_FEATURE = "tests/behave/login.feature:3"
# the `behave -f steps.usage` shape over the trimmed `xray.feature` and `check.feature`
USAGE = """\
@given('a project with a recorded Claude Code session')  # tests/behave/steps/xray_steps.py:10
    Given a project with a recorded Claude Code session  # tests/behave/xray.feature:4

@when('"ails xray --no-open" is started in the project')  # tests/behave/steps/xray_steps.py:15
    When "ails xray --no-open" is started in the project  # tests/behave/xray.feature:5

@when('I run "{command}"')  # tests/behave/steps/check_steps.py:8
    When I run "ails check"  # tests/behave/check.feature:4
"""
# `login.feature` launches `ails login`, which the trimmed `main.py` does not register
LOGIN_USAGE = USAGE + (
    "@when('I run \"{command}\" against that website')  # tests/behave/steps/login_steps.py:8\n"
    '    When I run "ails login" against that website  # tests/behave/login.feature:4\n'
)
FILES = {
    # trimmed `xray_steps.py`: imports a `bundled` helper (line 24), launches the binary with a literal subcommand
    # (line 37)
    XRAY_STEPS: (
        "import subprocess\n"
        "from behave import given, when\n"
        "from support import AILS_BIN, build_project\n"
        "from reporails_cli.bundled import get_xray_path\n\n\n"
        "@given('a project with a recorded Claude Code session')\n"
        "def step_project(context):\n    context.project = build_project(context.tmpdir)\n\n\n"
        "@when('\"ails xray --no-open\" is started in the project')\n"
        "def step_start(context):\n"
        '    context.proc = subprocess.Popen([str(AILS_BIN), "xray", "--no-open"], cwd=context.project)\n'
    ),
    # trimmed `check_steps.py` (line 70): the subcommand comes from the feature text, not from the module
    CHECK_STEPS: (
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
    # trimmed from `tests/behave/xray.feature`
    "tests/behave/xray.feature": (
        "Feature: ails xray serves a session's context window on the loopback address through the real binary\n\n"
        "  Scenario: The page and its session view load, and a call without the launch token is refused\n"
        "    Given a project with a recorded Claude Code session\n"
        '    When "ails xray --no-open" is started in the project\n'
    ),
    # trimmed from `tests/behave/check.feature`
    "tests/behave/check.feature": (
        "Feature: `ails check` scores and validates instruction files end-to-end\n\n"
        '  Scenario: ails check\n    When I run "ails check"\n'
    ),
    "src/reporails_cli/__init__.py": "",
    "src/reporails_cli/bundled/__init__.py": "def get_xray_path():\n    return None\n",
    # a real bundled page script and the two real data files named above
    XRAY_PAGE: "// api\n",
    MAP_ASSET: "{}\n",
    GATES_ASSET: "{}\n",
    "src/reporails_cli/core/__init__.py": "",
    # trimmed `core/xray/pages.py` (`HOST`) and `core/xray/sessions.py` (`session_entries`)
    "src/reporails_cli/core/xray/__init__.py": "",
    "src/reporails_cli/core/xray/pages.py": "HOST = '127.0.0.1'\n",
    "src/reporails_cli/core/xray/sessions.py": "def session_entries():\n    return ()\n",
    # trimmed `core/mapper/models.py` (`Models`)
    "src/reporails_cli/core/mapper/__init__.py": "",
    "src/reporails_cli/core/mapper/models.py": "class Models:\n    pass\n",
    "src/reporails_cli/interfaces/__init__.py": "",
    "src/reporails_cli/interfaces/cli/__init__.py": "",
    "src/reporails_cli/interfaces/cli/typer_app.py": "import typer\n\napp = typer.Typer()\n",
    # trimmed `xray_command.py`, with the `HOST` import of `xray_launch.py` (line 13)
    "src/reporails_cli/interfaces/cli/xray_command.py": (
        "from reporails_cli.core.xray.pages import HOST\n"
        "from reporails_cli.interfaces.cli.typer_app import app\n\n\n"
        '@app.command("xray")\ndef xray() -> None:\n    print(HOST)\n'
    ),
    # trimmed `check_command.py`, with the `Models` import it loads when the command runs (line 92)
    "src/reporails_cli/interfaces/cli/check_command.py": (
        "from reporails_cli.core.mapper.models import Models\n"
        "from reporails_cli.interfaces.cli.typer_app import app\n\n\n"
        '@app.command(rich_help_panel="Get started")\ndef check() -> None:\n    print(Models)\n'
    ),
    # trimmed `main.py`: only the two commands the scenarios launch are registered
    "src/reporails_cli/interfaces/cli/main.py": (
        "from reporails_cli.interfaces.cli import check_command, xray_command\n\n"
        "COMMAND_MODULES = (check_command, xray_command)\n"
    ),
    # the `xray`, `map` and `gates` entries, trimmed to name and modules (`map` and `gates` also list the data
    # files above)
    ".ails/backbone.yml": (
        "subsystems:\n"
        "  map:\n    modules:\n      - src/reporails_cli/core/mapper\n      - src/reporails_cli/bundled/lexicon\n"
        "  gates:\n    modules:\n      - src/reporails_cli/bundled/prices\n"
        "  xray:\n    modules:\n      - src/reporails_cli/core/xray\n      - src/reporails_cli/bundled/xray\n"
        "      - src/reporails_cli/interfaces/cli/xray_command.py\n"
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
    monkeypatch.setattr(script, "registered_subsystem_markers", lambda root: frozenset({"subsys_map"}))
    absent_tests, absent_scenarios = tree.root / "no-pytest.json", tree.root / "no-behave.json"
    args, extra = script.parse_args(
        ["plan", "--files", MAP_ASSET, "--test-map", str(absent_tests), "--scenario-map", str(absent_scenarios)]
    )

    lines, cmds = script.select(args, extra)

    out = "\n".join(lines)
    assert "map absent: no-pytest.json — build it with: uv run poe test_map" in lines
    assert "map absent: no-behave.json — build it with: uv run poe scenario_map" in lines
    block = _block(out, MAP_ASSET)
    assert block[0].startswith("  rule 3 (source asset)")
    assert _picked(block, "markers") == {"subsys_map"}
    assert "FALLBACK" not in out
    assert any(line.startswith("static behave reach: 2 scenarios, 2 step modules, ") for line in lines)
    behave = [cmd for cmd in cmds if cmd.display.startswith("python scripts/behave_parallel.py")]
    assert len(behave) == 1
    assert behave[0].argv[2:] == (CHECK_FEATURE,)
    assert XRAY_FEATURE not in behave[0].argv


def test_without_a_behave_map_an_asset_selects_only_the_scenarios_whose_steps_reach_its_subsystem(
    tree: Fixture,
) -> None:
    inp = tree.inputs()

    decision = tree.script.decide(XRAY_PAGE, inp)

    assert decision.behave == {XRAY_FEATURE}
    assert "behave-all" not in {name for name, _ in decision.fallbacks}
    assert inp.reach.header().startswith("static behave reach: 2 scenarios, 2 step modules, ")


def test_a_scenario_that_reaches_only_another_subsystem_is_not_selected(tree: Fixture) -> None:
    decision = tree.script.decide(MAP_ASSET, tree.inputs())

    assert decision.behave == {CHECK_FEATURE}
    assert XRAY_FEATURE not in decision.behave


def test_a_subsystem_no_scenario_reaches_selects_every_feature_and_says_why(tree: Fixture) -> None:
    decision = tree.script.decide(GATES_ASSET, tree.inputs())

    behave_all = [reason for name, reason in decision.fallbacks if name == "behave-all"]
    assert len(behave_all) == 1
    assert "no scenario statically reaches gates" in behave_all[0]
    assert not decision.behave


def test_a_launch_with_no_subcommand_to_resolve_is_selected_for_every_change_and_counted(tree: Fixture) -> None:
    _write(
        tree.root,
        {
            # trimmed from `tests/behave/login.feature` and `tests/behave/steps/login_steps.py` (line 86)
            "tests/behave/login.feature": (
                "Feature: `ails login` signs a machine in through the browser\n\n"
                "  Scenario: Signing in waits for the browser approval and stores the sign-in\n"
                '    When I run "ails login" against that website\n'
            ),
            LOGIN_STEPS: (
                "from behave import when\n"
                "from support import run_ails\n\n\n"
                "@when('I run \"{command}\" against that website')\n"
                "def step_run(context, command):\n"
                "    parts = command.split()\n"
                "    context.result = run_ails(context.project, *parts[1:], home=context.home)\n"
            ),
        },
    )

    decision = tree.script.decide(MAP_ASSET, tree.inputs(usage_text=LOGIN_USAGE))

    assert decision.behave == {CHECK_FEATURE, LOGIN_FEATURE}
    assert any("1 scenario(s) launch ails with no subcommand to resolve" in note for note in decision.notes)


def test_with_a_behave_map_the_map_selects_and_the_static_reach_is_not_built(tree: Fixture) -> None:
    mapped = {"src/reporails_cli/core/xray/pages.py": frozenset({CHECK_FEATURE})}
    inp = tree.inputs(mapped)

    decision = tree.script.decide(XRAY_PAGE, inp)

    assert decision.behave == {CHECK_FEATURE}
    assert inp.reach.header() is None


def test_a_root_test_helper_selects_what_the_behave_files_naming_a_helper_that_imports_it_reach(
    tree: Fixture,
) -> None:
    # the import chain of `check_named_steps.py` (line 16) -> `tests/dead_link_trigger.py` (line 9) ->
    # `tests/content_trigger.py`, with the first link on the xray step module
    xray_steps = tree.root / XRAY_STEPS
    xray_steps.write_text(
        "from tests.dead_link_trigger import DEAD_LINK_PROMPT\n" + xray_steps.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    _write(
        tree.root,
        {
            "tests/content_trigger.py": 'TRIGGER_PROMPT = "# Rules\\n"\n',
            "tests/dead_link_trigger.py": (
                "from tests.content_trigger import TRIGGER_PROMPT\n\n"
                'DEAD_LINK_PROMPT = TRIGGER_PROMPT + "\\nSee [the notes](notes.md).\\n"\n'
            ),
        },
    )

    decision = tree.script.decide("tests/content_trigger.py", tree.inputs())

    assert {name for name, _ in decision.fallbacks} == {"unit-suite", "integration-suite", "smoke-suite"}
    assert decision.behave == {XRAY_FEATURE}


SCALE_FEATURE = "tests/behave/xray_scale.feature:3"
SCALE_STEPS_FILE = "tests/behave/steps/xray_scale_steps.py"
# trimmed `xray_scale_steps.py` (line 25): no `reporails_cli` import, no launch; it hands its work to a step
# another module defines through `context.execute_steps` (line 27), with an f-string hole for the view name
SCALE_STEPS = (
    "import os\nimport tempfile\nfrom pathlib import Path\n\nfrom behave import given\n\n\n"
    "@given('the bundled page is served over a synthetic view at the design scale')\n"
    "def step_serve_scale(context):\n"
    '    path = Path(tempfile.gettempdir()) / f"xray_scale_{{os.getpid()}}.json"\n'
    "    context.execute_steps({call})\n"
)
SCALE_FILES = {
    # trimmed from `tests/behave/xray_scale.feature`
    "tests/behave/xray_scale.feature": (
        "Feature: The x-ray page keeps drawing and scrolling smoothly at the design scale\n\n"
        "  Scenario: The Graph tab draws at once, holds no element per call and scrolls at 30 fps or better\n"
        "    Given the bundled page is served over a synthetic view at the design scale\n"
    ),
}
# the delegated step, from `xray_steps.py` (line 1100): defined in the launching module, used by no feature in this
# tree, so the dry run lists it as unused; its launch line is the one of `step_start`
XRAY_VIEW_STEP = (
    "\n\n@given('the bundled page is served over the \"{name}\" fixture view')\n"
    "def step_serve_fixture(context, name):\n"
    '    context.proc = subprocess.Popen([str(AILS_BIN), "xray", "--no-open"], cwd=context.project)\n'
)
SCALE_USAGE = USAGE + (
    "\n@given('the bundled page is served over a synthetic view at the design scale')"
    "  # tests/behave/steps/xray_scale_steps.py:8\n"
    "    Given the bundled page is served over a synthetic view at the design scale"
    "  # tests/behave/xray_scale.feature:4\n"
    "\nUNUSED STEP DEFINITIONS[1]:\n"
    "  @given('the bundled page is served over the \"{name}\" fixture view')"
    "  # tests/behave/steps/xray_steps.py:20\n"
)
SCALE_TO_VIEW = "f'Given the bundled page is served over the \"{str(path)[:-5]}\" fixture view'"


def _scale(tree: Fixture, call: str, usage: str = SCALE_USAGE) -> object:
    """The fixture tree plus the scale scenario, whose step module calls `context.execute_steps(<call>)`."""
    xray_steps = tree.root / XRAY_STEPS
    _write(tree.root, {**SCALE_FILES, SCALE_STEPS_FILE: SCALE_STEPS.format(call=call)})
    xray_steps.write_text(xray_steps.read_text(encoding="utf-8") + XRAY_VIEW_STEP, encoding="utf-8")
    return tree.inputs(usage_text=usage)


def test_a_step_module_that_hands_work_to_a_launching_step_reaches_what_that_step_reaches(tree: Fixture) -> None:
    inp = _scale(tree, SCALE_TO_VIEW)

    asset = tree.script.decide(XRAY_PAGE, inp)
    other = tree.script.decide(MAP_ASSET, inp)

    assert asset.behave == {XRAY_FEATURE, SCALE_FEATURE}
    assert other.behave == {CHECK_FEATURE}
    assert not any("matches no step definition" in note for note in (*asset.notes, *other.notes))


def test_a_changed_steps_file_selects_the_scenarios_of_a_step_module_that_hands_work_to_it(tree: Fixture) -> None:
    inp = _scale(tree, SCALE_TO_VIEW)

    decision = tree.script.decide(XRAY_STEPS, inp)

    assert decision.rule == "6 (step definitions)"
    assert decision.behave == {XRAY_FEATURE, SCALE_FEATURE}


# a relay between the scale steps and the launching step, trimmed from `xray_tables_steps.py` (line 169): the scale
# step hands off to the relay's step, which hands off to the view step of `xray_steps.py`
RELAY_STEPS = (
    "from behave import given\n\n\n"
    "@given('the bundled page is served over a view holding {n:d} calls')\n"
    "def step_big_view(context, n):\n"
    "    context.execute_steps('Given the bundled page is served over the \"big\" fixture view')\n"
)
RELAY_USAGE = (
    SCALE_USAGE + "  @given('the bundled page is served over a view holding {n:d} calls')"
    "  # tests/behave/steps/xray_tables_steps.py:4\n"
)


def test_a_chain_of_two_hand_offs_is_followed_to_the_launching_step_and_back(tree: Fixture) -> None:
    _write(tree.root, {"tests/behave/steps/xray_tables_steps.py": RELAY_STEPS})
    inp = _scale(tree, "'Given the bundled page is served over a view holding 5000 calls'", RELAY_USAGE)

    asset = tree.script.decide(XRAY_PAGE, inp)
    steps = tree.script.decide(XRAY_STEPS, inp)

    assert asset.behave == {XRAY_FEATURE, SCALE_FEATURE}
    assert steps.behave == {XRAY_FEATURE, SCALE_FEATURE}


UNRESOLVED_CALLS = [
    pytest.param("'Given no step definition reads this text'", id="text-matching-no-definition"),
    pytest.param("path.read_text()", id="text-not-written-in-the-module"),
]


@pytest.mark.parametrize("call", UNRESOLVED_CALLS)
def test_a_step_text_handed_off_that_resolves_to_no_definition_reaches_every_subsystem(
    tree: Fixture, call: str
) -> None:
    inp = _scale(tree, call)

    decision = tree.script.decide(GATES_ASSET, inp)

    assert decision.behave == {SCALE_FEATURE}
    assert "behave-all" not in {name for name, _ in decision.fallbacks}
    assert any(
        "1 scenario(s) hand work to a step text that matches no step definition, selected for every change" in note
        for note in decision.notes
    )


@pytest.mark.parametrize("call", UNRESOLVED_CALLS)
def test_a_step_module_with_an_unresolved_hand_off_is_selected_for_every_steps_change(tree: Fixture, call: str) -> None:
    inp = _scale(tree, call)

    decision = tree.script.decide(CHECK_STEPS, inp)

    assert decision.behave == {CHECK_FEATURE, SCALE_FEATURE}
    assert any(note.startswith("1 step module(s) hand work to a step text") for note in decision.notes)


WORKFLOW_FEATURE = "tests/behave/xray_workflow.feature:3"
COMPOSITION_RECORD = "src/reporails_cli/core/platform/dto/xray_composition.py"
WORKFLOW_STEP_TEXT = "a project with a recorded Claude Code session that ran a Workflow of two phases"
WORKFLOW_USAGE = USAGE + (
    f"\n@given('{WORKFLOW_STEP_TEXT}')  # tests/behave/steps/xray_workflow_steps.py:6\n"
    f"    Given {WORKFLOW_STEP_TEXT}  # tests/behave/xray_workflow.feature:4\n"
)


def test_a_scenario_reaching_a_subsystem_only_through_its_pure_ring_record_is_not_selected_by_an_asset(
    tree: Fixture,
) -> None:
    backbone = tree.root / ".ails/backbone.yml"
    listed = "      - src/reporails_cli/core/xray\n"
    _write(
        tree.root,
        {
            "src/reporails_cli/core/platform/__init__.py": "",
            "src/reporails_cli/core/platform/dto/__init__.py": "",
            COMPOSITION_RECORD: 'COMPOSITION_KEYS = ("file",)\n',
            # trimmed `xray_workflow_steps.py` (line 16), with the dto import line of `test_xray_composition.py`
            "tests/behave/steps/xray_workflow_steps.py": (
                "from behave import given\n\n"
                "from reporails_cli.core.platform.dto.xray_composition import COMPOSITION_KEYS\n\n\n"
                f"@given('{WORKFLOW_STEP_TEXT}')\ndef step_workflow(context):\n    context.keys = COMPOSITION_KEYS\n"
            ),
            # trimmed from `tests/behave/xray_workflow.feature`
            "tests/behave/xray_workflow.feature": (
                "Feature: A Claude Code session with a Workflow run shows a workflow node on the x-ray canvas\n\n"
                "  Scenario: A Workflow run is one node naming the workflow, its phases, status, agents and tokens\n"
                f"    Given {WORKFLOW_STEP_TEXT}\n"
            ),
            ".ails/backbone.yml": backbone.read_text(encoding="utf-8").replace(
                listed, f"{listed}      - {COMPOSITION_RECORD}\n"
            ),
        },
    )

    decision = tree.script.decide(XRAY_PAGE, tree.inputs(usage_text=WORKFLOW_USAGE))

    assert XRAY_FEATURE in decision.behave
    assert WORKFLOW_FEATURE not in decision.behave


# --- every rule selects the union of its edges --------------------------------------------------

ROW_ID = "tests/unit/xray/test_xray_graph.py::test_a_composition_is_read"
COMPOSITION_TEST = "tests/unit/xray/test_xray_composition.py"
# `tests/unit/xray/test_xray_composition.py` (line 20) imports names from the dto module, so its import-time lines (a
# constant, a `Literal`) run when the test is collected and no map row records them
COMPOSITION_IMPORTS = [
    pytest.param(
        "from reporails_cli.core.platform.dto.xray_composition import COMPOSITION_KEYS\n", id="from-module-import-name"
    ),
    pytest.param("from reporails_cli.core.platform.dto import xray_composition\n", id="from-package-import-module"),
    pytest.param("import reporails_cli.core.platform.dto.xray_composition\n", id="import-module"),
]


@pytest.mark.parametrize("line", COMPOSITION_IMPORTS)
def test_a_source_module_with_rows_also_selects_every_test_file_that_imports_it(tree: Fixture, line: str) -> None:
    _write(
        tree.root,
        {
            "src/reporails_cli/core/platform/__init__.py": "",
            "src/reporails_cli/core/platform/dto/__init__.py": "",
            COMPOSITION_RECORD: 'COMPOSITION_KEYS = ("file",)\n',
            COMPOSITION_TEST: f"{line}\n\ndef test_composes():\n    assert True\n",
            # imports a sibling module only: the changed module does not reach it
            "tests/unit/xray/test_xray_sessions.py": (
                "from reporails_cli.core.xray.sessions import session_entries\n\n\n"
                "def test_sessions():\n    assert session_entries() == ()\n"
            ),
        },
    )
    rows = {COMPOSITION_RECORD: frozenset({ROW_ID})}

    decision = tree.script.decide(COMPOSITION_RECORD, tree.inputs(tests=rows))

    assert decision.rule == "3 (map rows)"
    assert decision.pytest == {ROW_ID, COMPOSITION_TEST}
    assert "unit-suite" not in {name for name, _ in decision.fallbacks}


A11Y_HELPER = "tests/behave/xray_a11y.mjs"
A11Y_FEATURE = "tests/behave/xray_a11y.feature"
A11Y_STEP_TEXT = "tabbing onto a canvas source node keeps focus on it after the canvas redraws for hover and focus"
# trimmed from `xray_a11y.mjs`, `xray_a11y.feature`, `steps/xray_a11y_steps.py` (runs the helper) and
# `steps/xray_fix_steps.py` (line 475: imports `_a11y` from it inside a step another feature uses)
A11Y_FILES = {
    A11Y_HELPER: "// usage: node xray_a11y.mjs <page-url> <mode> [width]\n",
    A11Y_FEATURE: (
        "Feature: The x-ray page works by keyboard, keeps its focus, and stays readable to every user\n\n"
        "  Scenario: Focus stays on a canvas source node through hover and focus redraws\n"
        f"    Then {A11Y_STEP_TEXT}\n"
    ),
    "tests/behave/steps/xray_a11y_steps.py": (
        "import subprocess\nfrom pathlib import Path\n\nfrom behave import then\n\n"
        'SCRIPT = Path(__file__).resolve().parents[1] / "xray_a11y.mjs"\n\n\n'
        "def _a11y(context, mode):\n"
        '    return subprocess.run(["node", str(SCRIPT), context.url, mode], check=False)\n\n\n'
        f"@then('{A11Y_STEP_TEXT}')\n"
        "def step_canvas_focus(context):\n"
        '    _a11y(context, "canvas-focus")\n'
    ),
}
A11Y_USAGE = USAGE + (
    f"\n@then('{A11Y_STEP_TEXT}')  # tests/behave/steps/xray_a11y_steps.py:12\n"
    f"    Then {A11Y_STEP_TEXT}  # tests/behave/xray_a11y.feature:4\n"
)
HIT_AREAS_STEP_TEXT = (
    "every rail marker and station dot still measures at least 24 pixels each way with the graph zoomed out"
)
CHECK_USES_A11Y = (
    f"\n\n@then('{HIT_AREAS_STEP_TEXT}')\n"
    "def step_hit_areas_zoomed(context):\n"
    "    from steps.xray_a11y_steps import _a11y\n\n"
    '    _a11y(context, "hit-areas", 1280)\n'
)


def _a11y(tree: Fixture) -> Any:
    """The fixture tree plus a helper with a sibling feature whose step module another step module imports."""
    _write(tree.root, A11Y_FILES)
    check_steps = tree.root / CHECK_STEPS
    check_steps.write_text(check_steps.read_text(encoding="utf-8") + CHECK_USES_A11Y, encoding="utf-8")
    return tree.inputs(usage_text=A11Y_USAGE)


def test_a_helper_with_a_sibling_feature_also_selects_what_the_files_naming_it_reach(tree: Fixture) -> None:
    decision = tree.script.decide(A11Y_HELPER, _a11y(tree))

    assert decision.behave == {A11Y_FEATURE, f"{A11Y_FEATURE}:3", CHECK_FEATURE}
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
            "scripts/call_shape.py": "def typed_build(pkg_root, config_file):\n    return None\n",
            "tests/unit/architecture/conftest.py": "from call_shape import typed_build  # noqa: E402\n",
            # the import line of `tests/unit/test_call_shape_pairs.py`
            "tests/unit/test_call_shape_pairs.py": (
                "from call_shape import typed_build\n\n\n"
                "def test_build():\n    assert typed_build(None, None) is None\n"
            ),
        },
    )

    decision = tree.script.decide("scripts/call_shape.py", tree.inputs())

    assert decision.rule == "11 (script)"
    assert decision.pytest == {"tests/unit/test_call_shape_pairs.py"}
    assert {name for name, _ in decision.fallbacks} == {"unit-suite"}


def test_a_shared_unit_helper_also_selects_what_the_behave_files_naming_it_reach(tree: Fixture) -> None:
    # `tests/unit/test_frontmatter_owner.py` (line 15) imports `with_run_exclusions` from `tests/unit/run_args.py`;
    # here a behave step module does
    xray_steps = tree.root / XRAY_STEPS
    xray_steps.write_text(
        "from tests.unit.run_args import with_run_exclusions\n" + xray_steps.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    _write(tree.root, {"tests/unit/run_args.py": "def with_run_exclusions(root, args):\n    return args\n"})

    decision = tree.script.decide("tests/unit/run_args.py", tree.inputs())

    assert {name for name, _ in decision.fallbacks} == {"unit-suite"}
    assert decision.behave == {XRAY_FEATURE}


# --- module tags and subsystem tags ---------------------------------------------------------------

GLOB = "src/reporails_cli/core/platform/contract/glob_pattern.py"
WALK = "src/reporails_cli/core/discovery/walk.py"
FIXERS = "src/reporails_cli/core/heal/fixers.py"
SELF_UPDATE = "src/reporails_cli/core/install/self_update.py"
DAEMON_CHILD = "src/reporails_cli/interfaces/daemon_child.py"
FOLDER_VALUES_TEST = "tests/unit/test_folder_values.py"
HOOK_RULES_TEST = "tests/unit/test_hook_handler_rules.py"
DISCOVERY_FEATURE = "tests/behave/discovery.feature"
HEAL_FEATURE = "tests/behave/heal_regression.feature"
# the real `subsystems:` entries of `.ails/backbone.yml`, trimmed to name and modules
REAL_BACKBONE = (
    "subsystems:\n"
    "  install:\n    modules:\n      - src/reporails_cli/core/install\n\n"
    "  discovery:\n    modules:\n      - src/reporails_cli/core/discovery\n\n"
    "  heal:\n    modules:\n      - src/reporails_cli/core/heal\n      - src/reporails_cli/interfaces/cli/heal.py\n"
)
REAL_FILES = {
    ".ails/backbone.yml": REAL_BACKBONE,
    "src/reporails_cli/__init__.py": "",
    "src/reporails_cli/core/__init__.py": "",
    "src/reporails_cli/core/platform/__init__.py": "",
    "src/reporails_cli/core/platform/contract/__init__.py": "",
    "src/reporails_cli/core/discovery/__init__.py": "",
    "src/reporails_cli/core/heal/__init__.py": "",
    "src/reporails_cli/core/install/__init__.py": "",
    "src/reporails_cli/interfaces/__init__.py": "",
    "src/reporails_cli/interfaces/cli/__init__.py": "",
    # the command registry, trimmed to the imports that register no command
    "src/reporails_cli/interfaces/cli/main.py": "from __future__ import annotations\n",
    GLOB: "GLOB_CHARS = frozenset('*?[{')\n",
    # trimmed from the import block of `discovery/walk.py` (line 26)
    WALK: (
        "from reporails_cli.core.platform.contract.glob_pattern import GLOB_CHARS\n\n\n"
        "def is_under():\n    return GLOB_CHARS\n"
    ),
    # trimmed from `heal/fixers.py` (line 17): it imports the walk module, never the glob module
    FIXERS: "from reporails_cli.core.discovery.walk import is_under\n\nFIXED = is_under\n",
    SELF_UPDATE: "from enum import Enum\nfrom pathlib import Path\n\nHERE = Path\n",
    DAEMON_CHILD: "VALUE = 1\n",
    # trimmed from the header of `tests/unit/test_folder_values.py`
    FOLDER_VALUES_TEST: (
        "import pytest\n\npytestmark = pytest.mark.module(\n"
        '    "src/reporails_cli/core/platform/policy/exclusion.py",\n'
        f'    "{GLOB}",\n)\n\n\ndef test_a_glob_escapes():\n    assert True\n'
    ),
    # trimmed from `tests/behave/discovery.feature` (a scenario tagged with the module it guards)
    DISCOVERY_FEATURE: (
        "@subsys_classify\nFeature: `ails check` discovers, classifies, and ranks instruction surfaces\n\n"
        f"  @e2e\n  @subsys_diagnostic\n  @module:{WALK}\n  @subsys_discovery\n"
        "  Scenario: Discovery finds every instruction surface and classifies each\n"
        "    Given a git project with a CLAUDE.md, a rules file, and an agent file\n"
    ),
    # trimmed from `tests/behave/heal_regression.feature`: a subsystem-wide scenario with no module tag
    HEAL_FEATURE: (
        "@subsys_heal\nFeature: `ails check` flags a healed file that has slipped since the heal\n\n"
        "  @e2e\n  @subsys_diagnostic\n"
        "  Scenario: A healed file whose findings came back is named in the text and the JSON output\n"
        "    Given a git project with two files that have findings\n"
    ),
}
DISCOVERY_SCENARIO = f"{DISCOVERY_FEATURE}:8"
HEAL_SCENARIO = f"{HEAL_FEATURE}:6"
REAL_MARKERS = frozenset({"subsys_install", "subsys_discovery", "subsys_heal"})


@pytest.fixture
def real(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Fixture:
    """A tree of trimmed real files: real module paths, import lines, backbone entries and test headers."""
    _write(tmp_path, REAL_FILES)
    return Fixture(_script_rooted_at(tmp_path, monkeypatch), tmp_path)


def test_a_tagged_module_selects_only_what_is_tagged_with_it_not_its_whole_subsystem(real: Fixture) -> None:
    decision = real.script.decide(WALK, real.inputs(markers=REAL_MARKERS))

    assert decision.rule == "1 (module tags)"
    assert decision.behave == {DISCOVERY_SCENARIO}
    assert not decision.pytest
    assert not decision.markers
    assert not decision.fallbacks


def test_a_test_tagged_with_two_modules_is_selected_by_a_change_to_either(real: Fixture) -> None:
    decision = real.script.decide(GLOB, real.inputs(markers=REAL_MARKERS))

    assert decision.pytest == {FOLDER_VALUES_TEST}


def test_a_shared_layer_file_selects_the_subsystems_that_import_it_through_other_modules(real: Fixture) -> None:
    """glob_pattern.py is imported by discovery/walk.py, which heal/fixers.py imports: heal is reached by chain."""
    decision = real.script.decide(GLOB, real.inputs(markers=REAL_MARKERS))

    assert decision.markers == {"subsys_discovery", "subsys_heal"}
    assert decision.behave == {DISCOVERY_SCENARIO, HEAL_SCENARIO}
    assert any("discovery, heal" in note for note in decision.notes)


def test_a_tagged_shared_layer_file_keeps_its_dependents_beside_the_tagged_tests(real: Fixture) -> None:
    decision = real.script.decide(GLOB, real.inputs(markers=REAL_MARKERS))

    assert decision.rule == "1 (module tags, shared layer)"
    assert decision.pytest == {FOLDER_VALUES_TEST}
    assert "subsys_heal" in decision.markers


def test_an_untagged_shared_layer_file_selects_its_dependent_subsystems_alone(real: Fixture) -> None:
    (real.root / FOLDER_VALUES_TEST).unlink()

    decision = real.script.decide(GLOB, real.inputs(markers=REAL_MARKERS))

    assert decision.rule == "2 (shared layer)"
    assert decision.markers == {"subsys_discovery", "subsys_heal"}
    assert not decision.pytest


def test_an_untagged_module_widens_to_the_marker_and_scenarios_of_its_subsystem(real: Fixture) -> None:
    (real.root / "src/reporails_cli/core/heal/record.py").write_text("VALUE = 1\n", encoding="utf-8")

    decision = real.script.decide("src/reporails_cli/core/heal/record.py", real.inputs(markers=REAL_MARKERS, tests={}))

    assert decision.rule == "3 (subsystem marker)"
    assert decision.markers == {"subsys_heal"}
    assert decision.behave == {HEAL_SCENARIO}
    assert not decision.fallbacks


def test_a_covering_subsystem_marker_no_test_is_tagged_with_falls_back_to_reach_all_loudly(real: Fixture) -> None:
    """`subsys_install` is registered and covers self_update.py, yet no test or scenario carries it."""
    decision = real.script.decide(SELF_UPDATE, real.inputs(markers=REAL_MARKERS))
    plan = real.script.build_plan([decision], real.root)
    lines = real.script.render(plan, real.script.commands(plan, [], argfile=True))

    assert f"  FALLBACK reach-all: {SELF_UPDATE} (no test is tagged subsys_install)" in lines
    assert {"unit-suite", "integration-suite", "smoke-suite", "behave-all"} <= plan.fallbacks
    assert not decision.markers


def test_a_test_tagged_with_the_covering_marker_is_selected_without_a_fallback(real: Fixture) -> None:
    # trimmed from the header of `tests/unit/test_hook_handler_rules.py`, tagged with the install subsystem
    tagged = "import pytest\n\npytestmark = pytest.mark.subsys_install\n\n\ndef test_a():\n    assert True\n"
    _write(real.root, {HOOK_RULES_TEST: tagged})

    decision = real.script.decide(SELF_UPDATE, real.inputs(markers=REAL_MARKERS))

    assert decision.markers == {"subsys_install"}
    assert not decision.fallbacks


def test_a_module_no_subsystem_covers_prints_the_reach_all_fallback_with_its_rule_name(real: Fixture) -> None:
    decision = real.script.decide(DAEMON_CHILD, real.inputs(markers=REAL_MARKERS))
    plan = real.script.build_plan([decision], real.root)
    lines = real.script.render(plan, real.script.commands(plan, [], argfile=True))

    reason = "no module tag or backbone subsystem maps it"
    assert f"  FALLBACK reach-all: {DAEMON_CHILD} ({reason})" in lines
    assert "  rule 4 (reach-all fallback)" in lines
    assert "  rule " not in lines
    assert {"unit-suite", "integration-suite", "smoke-suite", "behave-all"} <= plan.fallbacks
    assert "python scripts/behave_parallel.py" in {cmd.display for cmd in real.script.commands(plan, [], True)}


# --- rows with no module tag, tagged hooks and scripts, and the floors roots ------------------------

AGENT_MARKERS = "src/reporails_cli/core/discovery/agent_markers.py"
XRAY_AGENTS = "src/reporails_cli/core/xray/graph/agents.py"
XRAY_SHAPE_TEST = "tests/unit/xray/test_xray_agent_shape.py"
PRE_PUSH = ".githooks/pre-push"
PRE_PUSH_TEST = "tests/integration/test_pre_push_hook.py"
REVIEW_PARTS = "scripts/review_parts.py"
# a real id the pytest map lists for `discovery/agent_markers.py`, and the real header of its test file
FALLBACK_ID = "tests/unit/test_codex_fallback_scope.py::test_fallback_file_beside_agents_md_is_not_listed[False]"
FALLBACK_TEST = (
    '"""A Codex fallback instruction file named in the project config is detected and checked."""\n\n'
    "import pytest\n\npytestmark = pytest.mark.subsys_discovery\n\n\n"
    "def test_fallback_file_beside_agents_md_is_not_listed():\n    assert True\n"
)
XRAY_BACKBONE = REAL_BACKBONE + "\n  xray:\n    modules:\n      - src/reporails_cli/core/xray\n"
# trimmed from the header of `tests/unit/xray/test_xray_agent_shape.py`, and a test the xray subsystem alone covers
XRAY_SHAPE = (
    "import pytest\n\npytestmark = [\n    pytest.mark.unit,\n    pytest.mark.subsys_xray,\n"
    f'    pytest.mark.module("{XRAY_AGENTS}"),\n]\n\n\n'
    "def test_a_type_source_shows_its_launches():\n    assert True\n"
)
XRAY_OTHER_TEST = "tests/unit/xray/test_xray_cost.py"
XRAY_OTHER = "import pytest\n\npytestmark = pytest.mark.subsys_xray\n\n\ndef test_cost():\n    assert True\n"
# trimmed from the header of `tests/integration/test_pre_push_hook.py`
PRE_PUSH_TESTS = (
    f'import pytest\n\npytestmark = pytest.mark.module("{PRE_PUSH}", "scripts/release-gates.sh")\n\n\n'
    "def test_the_hook_gates_the_pushed_branch():\n    assert True\n"
)


def test_an_untagged_module_with_rows_also_selects_the_marker_and_scenarios_of_its_subsystem(real: Fixture) -> None:
    _write(real.root, {AGENT_MARKERS: "VALUE = 1\n", "tests/unit/test_codex_fallback_scope.py": FALLBACK_TEST})
    rows = {AGENT_MARKERS: frozenset({FALLBACK_ID})}

    decision = real.script.decide(AGENT_MARKERS, real.inputs(markers=REAL_MARKERS, tests=rows))

    assert decision.rule == "3 (map rows)"
    assert FALLBACK_ID in decision.pytest
    assert decision.markers == {"subsys_discovery"}
    assert decision.behave == {DISCOVERY_SCENARIO}
    assert not decision.fallbacks


def test_a_module_tagged_xray_file_selects_only_its_tagged_tests_not_the_subsystem(real: Fixture) -> None:
    _write(
        real.root,
        {
            ".ails/backbone.yml": XRAY_BACKBONE,
            XRAY_AGENTS: "VALUE = 1\n",
            XRAY_SHAPE_TEST: XRAY_SHAPE,
            XRAY_OTHER_TEST: XRAY_OTHER,
        },
    )

    decision = real.script.decide(XRAY_AGENTS, real.inputs(markers=REAL_MARKERS | {"subsys_xray"}))

    assert decision.rule == "1 (module tags)"
    assert decision.pytest == {XRAY_SHAPE_TEST}
    assert not decision.markers
    assert not decision.fallbacks


def test_a_tagged_git_hook_selects_the_tests_tagged_with_it(real: Fixture) -> None:
    _write(real.root, {PRE_PUSH: "#!/bin/sh\nexit 0\n", PRE_PUSH_TEST: PRE_PUSH_TESTS})

    decision = real.script.decide(PRE_PUSH, real.inputs(markers=REAL_MARKERS))

    assert decision.rule == "1 (module tags)"
    assert decision.pytest == {PRE_PUSH_TEST}


@pytest.mark.parametrize(
    ("file", "floors"),
    [
        pytest.param(REVIEW_PARTS, True, id="script-the-floors-count-as-a-caller"),
        pytest.param("src/reporails_cli/core/heal/fixers.py", True, id="package"),
        pytest.param("framework/README.md", True, id="rule-pack"),
        pytest.param("scripts/release-gates.sh", False, id="shell-script-no-floor-reads"),
        pytest.param(PRE_PUSH, False, id="git-hook"),
    ],
)
def test_the_floors_leg_runs_for_each_root_the_architecture_tests_read(real: Fixture, file: str, floors: bool) -> None:
    _write(real.root, {REVIEW_PARTS: "parts = 1\n"})
    decision = real.script.decide(file, real.inputs(markers=REAL_MARKERS))

    plan = real.script.build_plan([decision], real.root)

    assert plan.floors is floors
