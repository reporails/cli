"""Unit tests for scripts/behave_parallel.py: `feature:line` scenario selection and the collect filter.

Each test loads the script as a module, points its feature and JUnit folders at a tiny fixture tree in `tmp_path`,
and drives its own functions (`split_args`, `scenario_units`, `collect`) or its real `main` with the process
launcher replaced by a recorder that writes the JUnit a behave process would. No behave run starts.

- a `feature:line` selector schedules only the scenario that starts on, or holds a step on, that line;
- a whole-feature selector (and a feature named both whole and with a line) schedules every scenario of it;
- a background step line schedules every scenario of its feature;
- an outline's header line (where its tags are keyed) schedules every example of that outline, and no other scenario;
- a line no scenario holds is refused naming the file and line;
- no selector at all schedules every scenario of every feature (the release path);
- the collect filter drops the scenarios a process lists as skipped because they were not scheduled.
"""

from __future__ import annotations

import importlib.util
import sys
import textwrap
from pathlib import Path
from types import ModuleType

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates, pytest.mark.module("scripts/behave_parallel.py")]

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "behave_parallel.py"

# Lines: one=3 (steps 4-5), blank=6, two=7 (step 8), outline header=10, outlined step=11, its examples run on lines
# 14 and 15.
A_FEATURE = textwrap.dedent(
    """\
    Feature: Alpha

      Scenario: one
        Given a step
        When another step

      Scenario: two
        Given a step

      Scenario Outline: outlined
        Given <value>
        Examples:
          | value |
          | 1     |
          | 2     |
    """
)
B_FEATURE = textwrap.dedent(
    """\
    Feature: Beta

      Scenario: lone
        Given a step
    """
)
ONE, TWO, OUTLINE_HEAD, OUTLINE_STEP, BLANK = 3, 7, 10, 11, 6
ALL_A = {("a.feature", ONE), ("a.feature", TWO), ("a.feature", 14), ("a.feature", 15)}
LONE = ("b.feature", 3)


def load_script(path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location("behave_parallel_under_test", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def runner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """The script with its feature and JUnit folders in a fixture tree holding a.feature and b.feature."""
    features = tmp_path / "tests" / "behave"
    features.mkdir(parents=True)
    (features / "a.feature").write_text(A_FEATURE)
    (features / "b.feature").write_text(B_FEATURE)
    module = load_script(SCRIPT)
    monkeypatch.setattr(module, "ROOT", tmp_path.resolve())
    monkeypatch.setattr(module, "FEATURES", features.resolve())
    monkeypatch.setattr(module, "JUNIT", tmp_path.resolve() / "tmp" / "behave-junit")
    monkeypatch.setattr(module, "WORKERS", 2)
    monkeypatch.setattr(module, "hold_performance", lambda: None)
    return module


def feature_path(runner: ModuleType, name: str) -> Path:
    return runner.FEATURES / name


def scheduled(units: list[tuple[str, int, str]]) -> set[tuple[str, int]]:
    return {(name, line) for name, line, _ in units}


@pytest.mark.parametrize(
    ("selected", "expected"),
    [
        (TWO, {("a.feature", TWO)}),
        (4, {("a.feature", ONE)}),
        (5, {("a.feature", ONE)}),
        (OUTLINE_STEP, {("a.feature", 14), ("a.feature", 15)}),
        (OUTLINE_HEAD, {("a.feature", 14), ("a.feature", 15)}),
    ],
    ids=["start-line", "first-step", "last-step", "outline-step-selects-every-example", "outline-header-too"],
)
def test_line_selects_only_the_scenario_holding_it(runner: ModuleType, selected: int, expected: set) -> None:
    a = feature_path(runner, "a.feature")
    chosen, lines, extra = runner.split_args([f"{a}:{selected}"])
    units = runner.scenario_units(chosen, lines)
    assert scheduled(units) == expected
    assert extra == []


def test_whole_feature_schedules_every_scenario(runner: ModuleType) -> None:
    a = feature_path(runner, "a.feature")
    chosen, lines, _ = runner.split_args([str(a)])
    assert lines == {}
    assert scheduled(runner.scenario_units(chosen, lines)) == ALL_A


def test_feature_named_whole_and_with_a_line_runs_whole(runner: ModuleType) -> None:
    a = feature_path(runner, "a.feature")
    chosen, lines, _ = runner.split_args([f"{a}:{TWO}", str(a)])
    assert chosen == [a.resolve()]
    assert scheduled(runner.scenario_units(chosen, lines)) == ALL_A


# The shape of a tagged property outline in tests/behave/properties.feature: tags above the header, the header on
# line 6, its steps on 7-9, two example rows on 14 and 15, then a plain scenario on 17.
OUTLINED_FEATURE = textwrap.dedent(
    """\
    Feature: Properties

      @property @e2e @regression
      @subsys_lint
      @module:src/reporails_cli/core/lint/suppression.py
      Scenario Outline: A disabled rule appears in no output of <fixture>
        Given the fixture project "<fixture>"
        When I run every output format
        Then no output names a disabled rule

        @offline
        Examples:
          | fixture     |
          | claude_only |
          | directives  |

      Scenario: plain
        Given a step
    """
)
OUTLINE_HEADER, PLAIN = 6, 17


def test_an_outline_header_line_is_held_by_every_example_of_that_outline(runner: ModuleType, tmp_path: Path) -> None:
    """An outline's tag record is keyed by its header line; that line must select the outline's examples."""
    path = tmp_path / "outlined.feature"
    path.write_text(OUTLINED_FEATURE)

    every = {scenario.line for scenario, _ in runner.feature_scenarios(path)}
    assert every == {14, 15, PLAIN}

    held, unheld = runner.scenarios_holding(path, [OUTLINE_HEADER])

    assert sorted(s.line for s in held) == [14, 15]
    assert PLAIN not in {s.line for s in held}
    assert unheld == []


def test_non_feature_arguments_go_to_behave(runner: ModuleType) -> None:
    a = feature_path(runner, "a.feature")
    chosen, _, extra = runner.split_args(["--tags=-api", f"{a}:{TWO}", "notes.txt:5"])
    assert chosen == [a.resolve()]
    assert extra == ["--tags=-api", "notes.txt:5"]


# Lines: background step=4, first=6 (step 7), second=9 (step 10).
C_FEATURE = textwrap.dedent(
    """\
    Feature: Gamma

      Background:
        Given a shared step

      Scenario: first
        Given a step

      Scenario: second
        Given a step
    """
)


def test_a_background_step_line_selects_every_scenario_of_its_feature(runner: ModuleType) -> None:
    c = feature_path(runner, "c.feature")
    c.write_text(C_FEATURE)

    chosen, lines, _ = runner.split_args([f"{c}:4"])

    assert scheduled(runner.scenario_units(chosen, lines)) == {("c.feature", 6), ("c.feature", 9)}


def test_line_no_scenario_holds_is_refused(runner: ModuleType) -> None:
    a = feature_path(runner, "a.feature")
    chosen, lines, _ = runner.split_args([f"{a}:{BLANK}"])
    with pytest.raises(SystemExit, match=f"a.feature:{BLANK}: no scenario holds that line"):
        runner.scenario_units(chosen, lines)


def fake_launcher(runner: ModuleType, recorded: list[tuple[str, int, str]]):
    """A run_bucket stand-in: records its units and writes the JUnit behave writes, skipped rows included."""

    class Done:
        def wait(self) -> int:
            return 0

    def run_bucket(index: int, units: list, extra: list[str], out_dir: Path) -> Done:
        recorded.extend(units)
        worker_dir = out_dir / f"worker-{index}"
        worker_dir.mkdir()
        mine = {(name, line) for name, line, _ in units}
        everything = runner.scenario_units(sorted(runner.FEATURES.glob("*.feature")))
        for stem in {Path(name).stem for name, _, _ in units}:
            cases = "".join(
                f'<testcase name="{scenario}" time="1.0" status="{"passed" if (name, line) in mine else "skipped"}"/>'
                for name, line, scenario in everything
                if Path(name).stem == stem
            )
            (worker_dir / f"TESTS-{stem}.xml").write_text(f"<testsuite>{cases}</testsuite>")
        return Done()

    return run_bucket


@pytest.mark.parametrize(
    ("args", "expected", "summary"),
    [
        (["a.feature:7"], {("a.feature", TWO)}, "1 scenarios in 1 features"),
        (["a.feature:3", "b.feature"], {("a.feature", ONE), LONE}, "2 scenarios in 2 features"),
        (["a.feature"], ALL_A, "4 scenarios in 1 features"),
        ([], ALL_A | {LONE}, "5 scenarios in 2 features"),
    ],
    ids=["one-scenario", "line-plus-whole-feature", "whole-feature", "no-argument-runs-everything"],
)
def test_main_schedules_the_selected_scenarios(
    runner: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    args: list[str],
    expected: set,
    summary: str,
) -> None:
    recorded: list[tuple[str, int, str]] = []
    monkeypatch.setattr(runner, "run_bucket", fake_launcher(runner, recorded))
    argv = [str(runner.FEATURES / a) for a in args]
    monkeypatch.setattr(sys, "argv", ["behave_parallel.py", *argv])
    assert runner.main() == 0
    assert len(recorded) == len(expected)
    assert scheduled(recorded) == expected
    assert summary in capsys.readouterr().out


def test_collect_counts_only_the_scheduled_scenarios(runner: ModuleType, tmp_path: Path) -> None:
    worker = tmp_path / "out" / "worker-0"
    worker.mkdir(parents=True)
    (worker / "TESTS-a.xml").write_text(
        "<testsuite>"
        '<testcase name="one" time="2.0" status="skipped"/>'
        '<testcase name="two" time="3.0" status="passed"/>'
        "</testsuite>"
    )
    units = [("a.feature", TWO, "two")]
    rows, scenarios = runner.collect(tmp_path / "out", units)
    assert rows == [("a", "ok", 3.0, 1)]
    assert scenarios == [(3.0, "a", "two")]


def test_collect_keeps_a_failed_scheduled_scenario_and_drops_an_unscheduled_failure(
    runner: ModuleType, tmp_path: Path
) -> None:
    worker = tmp_path / "out" / "worker-0"
    worker.mkdir(parents=True)
    (worker / "TESTS-a.xml").write_text(
        "<testsuite>"
        '<testcase name="one" time="1.0" status="failed"/>'
        '<testcase name="two" time="1.0" status="failed"/>'
        "</testsuite>"
    )
    rows, _ = runner.collect(tmp_path / "out", [("a.feature", ONE, "one")])
    assert rows == [("a", "FAIL", 1.0, 1)]
    rows, _ = runner.collect(tmp_path / "out", [("b.feature", 3, "lone")])
    assert rows == []
