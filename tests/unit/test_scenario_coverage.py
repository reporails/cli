"""Unit test for scripts/scenario_coverage.py: which scenarios a measured source line is attributed to.

This is a unit test because the attribution rule is unreachable from outside without a multi-minute coverage
build over behave processes. The test writes the data files such a build leaves (coverage's `CoverageData` with
`set_context` and `add_lines`, files under the module's SOURCE) and reads them through `read_bucket`:

- a line recorded under a scenario's context lists that scenario, and a line two scenarios ran lists both;
- a line recorded under the empty context (setup the bucket ran outside any scenario) lists every scenario of the
  bucket;
- a file outside SOURCE is absent from the map;
- the map is `{relpath: {line: [scenario id, ...]}}` with string lines and sorted ids.

The labeller and the build deadline are covered too:

- `_enter` runs in a fresh `python` subprocess (it isolates `sys.monitoring` and the environment) under coverage
  with the `sysmon` core: a helper run under two scenario ids lists both ids on each of its lines (producer:
  `_enter`, through `Coverage.switch_context` and `sys.monitoring.restart_events`; reader:
  `CoverageData.contexts_by_lineno`), `COVERAGE_PROCESS_CONFIG` decodes to `context == <the running id>` inside a
  scenario (producer: `_enter`; decoder: `CoverageConfig.deserialize`) and is back to its original value after
  `_enter("")`.
- In the same kind of subprocess, the body of a `functools` cache (a function, a method, a nested function) defined
  under SOURCE or under the suite's `tests` folder (the step file loaded through behave's own `exec_file`) lists both
  scenarios that call it, while the same cache in another package keeps the first scenario's entry (producer:
  `_enter`, emptying those caches).
- `build` with a bucket that never exits stops at its `timeout`, writes the map and warns about the scenario that
  did not finish (producer: `build`, through `_not_green`; the stand-in bucket is a `sleep` the test launches in
  place of `behave_parallel.run_bucket`).
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import textwrap
from pathlib import Path
from types import ModuleType

import pytest
from coverage import CoverageData

pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates, pytest.mark.module("scripts/scenario_coverage.py")]

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "scenario_coverage.py"
A = "tests/behave/x.feature:3"
B = "tests/behave/x.feature:9"
SETUP_LINE, A_LINE, B_LINE, SHARED_LINE = 1, 10, 20, 30
CORE = "src/reporails_cli/core.py"


def load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("scenario_coverage_under_test", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def mapped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, dict[str, list[str]]]:
    """The map `read_bucket` extracts from a bucket's data: one source file and one file outside the source."""
    module = load_script()
    root = tmp_path.resolve()
    source = root / "src" / "reporails_cli"
    source.mkdir(parents=True)
    inside, outside = source / "core.py", root / "other.py"
    for path in (inside, outside):
        path.write_text("\n" * 40, encoding="utf-8")
    monkeypatch.setattr(module, "ROOT", root)
    monkeypatch.setattr(module, "SOURCE", source)
    data_dir = root / "cov"
    data_dir.mkdir()
    rc = root / "coveragerc"
    rc.write_text(f"[run]\nparallel = True\nsource = {source}\n", encoding="utf-8")
    data = CoverageData(basename=str(data_dir / ".coverage.bucket"), suffix=None)
    for context, lines in (
        ("", [SETUP_LINE]),
        (A, [A_LINE, SHARED_LINE]),
        (B, [B_LINE, SHARED_LINE]),
    ):
        data.set_context(context)
        data.add_lines({str(inside): lines})
    data.set_context(A)
    data.add_lines({str(outside): [5]})
    data.write()
    result: dict[str, dict[str, list[str]]] = module.read_bucket(data_dir, rc, [A, B])
    return result


def test_scenarios_get_their_own_lines_and_the_shared_line_lists_both(mapped: dict[str, dict[str, list[str]]]) -> None:
    per_line = mapped[CORE]
    assert per_line[str(A_LINE)] == [A]
    assert per_line[str(B_LINE)] == [B]
    assert per_line[str(SHARED_LINE)] == [A, B]


def test_empty_context_lines_belong_to_every_scenario_of_the_bucket(mapped: dict[str, dict[str, list[str]]]) -> None:
    assert mapped[CORE][str(SETUP_LINE)] == [A, B]


def test_merged_buckets_list_each_lines_ids_sorted() -> None:
    module = load_script()
    first = {CORE: {"4": ["tests/behave/x.feature:30", "tests/behave/x.feature:9"]}}
    second = {CORE: {"4": ["tests/behave/x.feature:12", "tests/behave/x.feature:3"], "5": [B]}}
    merged: dict[str, dict[str, list[str]]] = {}
    module._merge(merged, first)
    module._merge(merged, second)
    assert merged[CORE]["4"] == [
        "tests/behave/x.feature:12",
        "tests/behave/x.feature:3",
        "tests/behave/x.feature:30",
        "tests/behave/x.feature:9",
    ]
    assert merged[CORE]["5"] == [B]


def test_a_feature_path_no_feature_file_answers_to_is_refused(tmp_path: Path) -> None:
    module = load_script()
    with pytest.raises(SystemExit, match=r"nowhere\.feature"):
        module.feature_paths([str(tmp_path / "nowhere.feature")])
    with pytest.raises(SystemExit, match=r"cache\.feature:3"):
        module.feature_paths(["tests/behave/cache.feature:3"])


def test_a_named_feature_path_resolves_to_its_file() -> None:
    module = load_script()
    assert module.feature_paths(["tests/behave/cache.feature"]) == [module.FEATURES / "cache.feature"]
    assert module.feature_paths([]) is None


def test_feature_paths_read_their_arguments_as_behave_parallel_does(tmp_path: Path) -> None:
    """`behave_parallel.split_args` owns the feature-argument rule; the map build reads arguments the same way.

    A feature named both whole and with a line runs whole there, so it maps whole here; a feature file outside the
    feature folder is refused with the owner's message.
    """
    module = load_script()
    both = ["tests/behave/cache.feature", "tests/behave/cache.feature:3"]
    assert module.feature_paths(both) == [module.FEATURES / "cache.feature"]
    outside = tmp_path / "elsewhere.feature"
    outside.write_text("Feature: elsewhere\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="feature files must live in"):
        module.feature_paths([str(outside)])


def test_file_outside_source_is_absent_and_the_shape_holds(mapped: dict[str, dict[str, list[str]]]) -> None:
    assert list(mapped) == [CORE]
    per_line = mapped[CORE]
    assert sorted(per_line) == sorted(str(n) for n in (SETUP_LINE, A_LINE, B_LINE, SHARED_LINE))
    id_lists = list(per_line.values())
    assert id_lists
    assert all(ids == sorted(ids) and ids for ids in id_lists)


LABEL_SCRIPT = textwrap.dedent(
    """
    import importlib.util, json, os, sys
    from pathlib import Path
    from coverage import Coverage, CoverageData
    from coverage.config import CoverageConfig

    script, work = sys.argv[1], Path(sys.argv[2])
    spec = importlib.util.spec_from_file_location("sc_under_test", script)
    sc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sc)
    helper = work / "helper.py"
    helper.write_text("def run():\\n    x = 1\\n    return x\\n", encoding="utf-8")
    sys.path.insert(0, str(work))
    rc = work / "rc"
    rc.write_text(f"[run]\\ncore = sysmon\\nsource = {work}\\n", encoding="utf-8")
    original = "original-config"
    os.environ[sc._CONFIG_ENV] = original
    cov = Coverage(data_file=str(work / ".cov"), config_file=str(rc))
    cov.start()
    import helper as h
    sc._enter("a.feature:3", original)
    h.run()
    sc._enter("b.feature:7", original)
    h.run()
    inside = CoverageConfig.deserialize(os.environ[sc._CONFIG_ENV]).context
    sc._enter("", original)
    restored = os.environ[sc._CONFIG_ENV]
    cov.stop()
    cov.save()
    data = CoverageData(basename=str(work / ".cov"))
    data.read()
    print(json.dumps({"lines": data.contexts_by_lineno(str(helper)), "inside": inside, "restored": restored}))
    """
)


def test_enter_labels_every_scenario_that_runs_a_line_and_switches_the_child_config(tmp_path: Path) -> None:
    done = subprocess.run(
        [sys.executable, "-c", LABEL_SCRIPT, str(SCRIPT), str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout.splitlines()[-1])
    body_lines = [line for line in ("2", "3") if line in seen["lines"]]
    assert body_lines, seen["lines"]
    for line in body_lines:
        assert {"a.feature:3", "b.feature:7"} <= set(seen["lines"][line]), seen["lines"]
    assert seen["inside"] == "b.feature:7"
    assert seen["restored"] == "original-config"


CACHED_HELPER = textwrap.dedent(
    """\
    import functools

    @functools.cache
    def load():
        x = 1
        return x

    class Holder:
        @functools.lru_cache(maxsize=4)
        def value(self):
            y = 2
            return y

    HOLDER = Holder()

    def make():
        @functools.lru_cache(maxsize=4)
        def nested():
            z = 3
            return z
        return nested

    NESTED = make()
    """
)

CACHE_SCRIPT = textwrap.dedent(
    """
    import importlib.util, json, sys
    from pathlib import Path
    from types import SimpleNamespace
    from behave.runner_util import exec_file
    from coverage import Coverage, CoverageData

    script, work, helper_text = sys.argv[1], Path(sys.argv[2]), sys.argv[3]

    def load(name, path):
        if path.parent.name == "steps":  # loaded as behave loads a step file
            namespace = {}
            exec_file(str(path), namespace)
            return SimpleNamespace(**namespace)
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    sc = load("sc_under_test", Path(script))
    sc.ROOT, sc.SOURCE = work, work / "src" / "reporails_cli"
    files = {
        "package": sc.SOURCE / "cache_probe.py",
        "steps": work / "tests" / "behave" / "steps" / "probe_steps.py",
        "other": work / "site" / "other_package" / "cache_probe.py",
    }
    for path in files.values():
        path.parent.mkdir(parents=True)
        path.write_text(helper_text, encoding="utf-8")
    rc = work / "rc"
    rc.write_text(f"[run]\\ncore = sysmon\\nsource = {work}\\n", encoding="utf-8")
    cov = Coverage(data_file=str(work / ".cov"), config_file=str(rc))
    cov.start()
    modules = {name: load(f"{name}_cache_probe", path) for name, path in files.items()}
    for scenario in ("a.feature:3", "b.feature:7"):
        sc._enter(scenario, None)
        for module in modules.values():
            module.load()
            module.HOLDER.value()
            module.NESTED()
    sc._enter("", None)
    cov.stop()
    cov.save()
    data = CoverageData(basename=str(work / ".cov"))
    data.read()
    lines = helper_text.splitlines()
    bodies = [str(lines.index(text) + 1) for text in ("    x = 1", "        y = 2", "        z = 3")]
    other = modules["other"]
    print(json.dumps({
        "bodies": bodies,
        "contexts": {name: data.contexts_by_lineno(str(path)) for name, path in files.items()},
        "other_sizes": [other.load.cache_info().currsize, other.Holder.value.cache_info().currsize,
                        other.NESTED.cache_info().currsize],
    }))
    """
)


def test_each_scenario_runs_the_cached_bodies_an_earlier_scenario_filled(tmp_path: Path) -> None:
    """A later scenario of the same behave process reaches the body of a `functools` cache (a function, a method, a
    nested function) defined under SOURCE or under the suite's `tests` folder as it would in a process of its own,
    so its lines list both scenarios (producer: `_enter` emptying those caches; reader:
    `CoverageData.contexts_by_lineno`). The same cache defined in another package keeps what the first scenario put
    in it, so its body lists only that scenario."""
    done = subprocess.run(
        [sys.executable, "-c", CACHE_SCRIPT, str(SCRIPT), str(tmp_path.resolve()), CACHED_HELPER],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    seen = json.loads(done.stdout.splitlines()[-1])
    contexts = seen["contexts"]
    assert len(seen["bodies"]) == 3
    for line in seen["bodies"]:
        for own in ("package", "steps"):
            assert sorted(contexts[own].get(line, [])) == ["a.feature:3", "b.feature:7"], (own, line, contexts[own])
        assert contexts["other"].get(line, []) == ["a.feature:3"], (line, contexts["other"])
    assert seen["other_sizes"] == [1, 1, 1]


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in bucket is a POSIX `sleep` in its own session")
@pytest.mark.timeout(30)
def test_build_stops_a_bucket_that_never_finishes_and_still_writes_the_map(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = load_script()
    started: list[subprocess.Popen[bytes]] = []

    def hanging_bucket(
        index: int, units: list[object], extra: list[str], out_dir: Path, env: object = None
    ) -> subprocess.Popen[bytes]:
        (out_dir / f"worker-{index}").mkdir()
        proc = subprocess.Popen(["sleep", "1000"], start_new_session=True)
        started.append(proc)
        return proc

    monkeypatch.setattr(module.behave_parallel, "run_bucket", hanging_bucket)
    out = tmp_path / "map.json"
    assert module.build(out, None, 1, [module.FEATURES / "cache.feature"], timeout=2) == 0
    assert started
    assert all(proc.poll() is not None for proc in started)
    assert json.loads(out.read_text(encoding="utf-8")) == {}
    captured = capsys.readouterr()
    err = captured.err
    assert "build deadline of 2s reached" in captured.out  # the deadline, not the bucket, ended the wait
    assert "behave process 0 (exit -15)" in err  # the bucket died of the SIGTERM `stop_group` sent
    assert "WARNING scenario not green under coverage: tests/behave/cache.feature:" in err
