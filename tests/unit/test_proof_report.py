"""Unit tests for scripts/proof_report.py and scripts/test_coverage_map.py.

A test counts as proven only with a recorded kill of a mutant planted in the code it guards. The
suite builds a tiny package and tiny tests in a temp folder, maps them with the real pytest
coverage map, probes the package with the real mutation probe, and reads the labels back:

- a test that kills a mutant is `proven` and names that mutant;
- a test that reaches the mutated line but kills nothing is `unproven`;
- a test that reaches no sampled line is `unproven: not reached`;
- a module whose covering tests are red on the unmutated source is skipped, loudly;
- the tool refuses to run in the main working tree, on an unknown module, on a missing map.
"""

from __future__ import annotations

import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.module("scripts/proof_report.py", "scripts/test_coverage_map.py")

_SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
_PKG = "tinypkg"


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


proof_report = _load("proof_report")
test_coverage_map = _load("test_coverage_map")

_CALC = f"src/{_PKG}/calc.py"
_FILES = {
    "pytest.ini": "[pytest]\npythonpath = src\n",
    f"src/{_PKG}/__init__.py": "",
    _CALC: 'def classify(n):\n    if n >= 10:\n        return "big"\n    return "small"\n',
    f"src/{_PKG}/broken.py": "def double(n):\n    return n * 2\n",
    f"src/{_PKG}/mixed.py": "def inc(n):\n    return n + 1\n",
    f"src/{_PKG}/flaky_mod.py": "def one():\n    return 1\n",
    f"src/{_PKG}/many.py": "def is_zero(n):\n    return n == 0\n",
    "tests/unit/test_calc.py": (
        f"from {_PKG}.calc import classify\n\n\n"
        'def test_boundary_is_big():\n    assert classify(10) == "big"\n\n\n'
        'def test_small_is_small():\n    assert classify(1) == "small"\n\n\n'
        "def test_loose_reaches_but_proves_nothing():\n"
        "    result = classify(11)\n    assert result is None or isinstance(result, str)\n"
    ),
    "tests/unit/test_broken.py": (
        f"from {_PKG}.broken import double\n\n\ndef test_double_red():\n    assert double(2) == 5\n"
    ),
    "tests/unit/test_mixed.py": (
        f"from {_PKG}.mixed import inc\n\n\n"
        "def test_inc_green():\n    assert inc(1) == 2\n\n\n"
        "def test_inc_red():\n    assert inc(1) == 3\n"
    ),
    # fails on the mutant's first run only (the counter file), so its kill does not confirm
    "tests/unit/test_flaky_mod.py": (
        f"from pathlib import Path\n\nfrom {_PKG}.flaky_mod import one\n\n\n"
        "def test_flaky_kill():\n"
        '    counter = Path(__file__).with_name("flaky.count")\n'
        "    n = int(counter.read_text()) if counter.exists() else 0\n"
        "    counter.write_text(str(n + 1))\n"
        "    assert one() == 1 or n > 1\n"
    ),
    "tests/unit/test_many.py": (
        f"from {_PKG}.many import is_zero\n\n\n"
        "def test_a():\n    assert is_zero(0)\n\n\n"
        "def test_b():\n    assert not is_zero(1)\n\n\n"
        "def test_c():\n    assert is_zero(0)\n\n\n"
        "def test_d():\n    assert not is_zero(2)\n"
    ),
    "tests/unit/test_unrelated.py": "def test_arithmetic():\n    assert 1 + 1 == 2\n",
    "tests/integration/test_flow.py": (
        f'from {_PKG}.calc import classify\n\n\ndef test_flow_boundary():\n    assert classify(10) == "big"\n'
    ),
}
_BOUNDARY = "tests/unit/test_calc.py::test_boundary_is_big"
_SMALL = "tests/unit/test_calc.py::test_small_is_small"
_LOOSE = "tests/unit/test_calc.py::test_loose_reaches_but_proves_nothing"
_UNRELATED = "tests/unit/test_unrelated.py::test_arithmetic"
_FLOW = "tests/integration/test_flow.py::test_flow_boundary"
_RED = "tests/unit/test_mixed.py::test_inc_red"
_FLAKY = "tests/unit/test_flaky_mod.py::test_flaky_kill"
_MANY = "tests/unit/test_many.py::test_"
_MODULES = "calc.py,broken.py,mixed.py,flaky_mod.py"


class _Run:
    """The tiny project after one map build, one proof run and one resumed run."""

    def __init__(
        self, root: Path, report: dict[str, Any], capped: dict[str, Any], resume_log: str, calc_after: str
    ) -> None:
        self.root = root
        self.report = report
        self.capped = capped
        self.resume_log = resume_log
        self.calc_after = calc_after


def _project(root: Path) -> None:
    for rel, text in _FILES.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


@pytest.fixture(scope="module")
def tiny(tmp_path_factory: pytest.TempPathFactory) -> Iterator[_Run]:
    root = tmp_path_factory.mktemp("proofproj")
    _project(root)
    with pytest.MonkeyPatch.context() as mp:
        mp.chdir(root)
        mp.setattr(proof_report, "SRC_PREFIX", f"src/{_PKG}")
        mp.setenv("MUTATION_PROBE_PYTEST", f"{sys.executable} -m pytest")
        built = test_coverage_map.main(["build", "--out", "map.json", "--source", f"src/{_PKG}", "tests"])
        assert built == 0
        (root / "tests/unit/flaky.count").unlink(missing_ok=True)  # the map build ran the flaky test once
        common = [
            "--test-map",
            "map.json",
            "--out",
            "report.json",
            "--tiers",
            "unit,integration",
            "--max-mutants",
            "10",
            "--confirm-kills",
            "1",
            "--allow-no-model",
        ]
        first = proof_report.main(["run", "--modules", _MODULES, "--log", "run.log", *common])
        assert first == 0
        report = json.loads((root / "report.json").read_text(encoding="utf-8"))
        again = proof_report.main(["run", "--modules", _MODULES, "--resume", "--log", "resume.log", *common])
        assert again == 0
        capped_args = [
            "--allow-no-model",
            "--modules",
            "many.py",
            "--test-map",
            "map.json",
            "--out",
            "capped/report.json",
        ]
        (root / "capped").mkdir()
        assert proof_report.main(["run", *capped_args, "--tiers", "unit", "--max-covering", "2"]) == 0
        capped = json.loads((root / "capped/report.json").read_text(encoding="utf-8"))
        yield _Run(root, report, capped, (root / "resume.log").read_text(encoding="utf-8"), (root / _CALC).read_text())


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_test_that_kills_a_mutant_is_proven_with_that_mutant(tiny: _Run) -> None:
    entry = tiny.report["tests"][_BOUNDARY]
    kills = {(k["operator"], k["replacement"]) for k in entry["kills"]}
    assert entry["label"] == "proven"
    assert ("swap", ">") in kills, "the boundary test is the only one that kills `>=` -> `>`"
    assert tiny.report["tests"][_FLOW]["label"] == "proven"


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_test_that_reaches_the_line_but_kills_nothing_is_unproven(tiny: _Run) -> None:
    entry = tiny.report["tests"][_LOOSE]
    assert entry["reached"] > 0
    assert entry["kills"] == []
    assert entry["label"] == "unproven"


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_test_that_reaches_no_sampled_line_is_unproven_not_reached(tiny: _Run) -> None:
    entry = tiny.report["tests"][_UNRELATED]
    assert entry["reached"] == 0
    assert entry["label"] == "unproven: not reached"


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_kill_rates_are_per_tier_over_the_one_sample(tiny: _Run) -> None:
    rates = tiny.report["modules"]["calc.py"]["kill_rate"]
    assert rates["unit"] == {"killed": 4, "planted": 4}
    assert rates["integration"] == {"killed": 3, "planted": 4}
    assert rates["any"] == {"killed": 4, "planted": 4, "survived_capped": 0}


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_module_with_red_covering_tests_is_skipped_and_named(tiny: _Run) -> None:
    module = tiny.report["modules"]["broken.py"]
    assert module["status"] == "skipped"
    assert "baseline" in module["reason"]
    assert "test_double_red" in module["reason"]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_source_is_restored_after_the_run(tiny: _Run) -> None:
    assert tiny.calc_after == _FILES[_CALC]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_resume_skips_a_probed_module_and_reruns_only_the_skipped_one(tiny: _Run) -> None:
    assert "1/4 modules" in tiny.resume_log
    assert "module 1/1 broken.py" in tiny.resume_log
    assert " mutant " not in tiny.resume_log


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_test_map_has_the_scenario_map_shape(tiny: _Run) -> None:
    mapping = json.loads((tiny.root / "map.json").read_text(encoding="utf-8"))
    per_line = mapping[_CALC]
    assert {_BOUNDARY, _SMALL, _LOOSE} <= set(per_line["2"])
    assert per_line, "the mapped module has lines"
    assert all(line.isdigit() for line in per_line)
    sidecar = json.loads((tiny.root / "map.tests.json").read_text(encoding="utf-8"))
    assert _UNRELATED in sidecar


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_refuses_to_run_in_the_main_working_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _project(tmp_path)
    _git(tmp_path, "init", "-q")
    monkeypatch.chdir(tmp_path / "src")
    code = proof_report.main(["run", "--modules", "calc.py", "--test-map", "map.json"])
    assert code != 0
    assert "main working tree" in capsys.readouterr().err
    assert not (tmp_path / "tests/proof").exists()


def _git(root: Path, *args: str) -> None:
    ident = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "-C", str(root), *ident, *args], check=True, capture_output=True)


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_a_linked_worktree_is_allowed_and_its_main_tree_refused(tmp_path: Path) -> None:
    main = tmp_path / "main"
    main.mkdir()
    _git(main, "init", "-q")
    _git(main, "commit", "-q", "--allow-empty", "-m", "c")
    _git(main, "worktree", "add", "-q", "--detach", str(tmp_path / "linked"))
    assert proof_report.main_tree_error(tmp_path / "linked") is None
    error = proof_report.main_tree_error(main)
    assert error is not None
    assert "main working tree" in error


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize(
    ("argv", "named"),
    [
        (["--modules", "nope.py", "--test-map", "map.json"], "nope.py"),
        (["--modules", "calc.py", "--test-map", "absent.json"], "absent.json"),
        (["--modules", "calc.py", "--test-map", "map.json", "--tiers", "fuzz"], "fuzz"),
    ],
)
def test_refuses_unknown_module_missing_map_and_unknown_tier(
    tiny: _Run, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], argv: list[str], named: str
) -> None:
    monkeypatch.chdir(tiny.root)
    monkeypatch.setattr(proof_report, "SRC_PREFIX", f"src/{_PKG}")
    code = proof_report.main(["run", "--out", "never.json", "--tiers", "unit,integration", *argv])
    assert code != 0
    assert named in capsys.readouterr().err
    assert not (tiny.root / "never.json").exists()


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize(
    ("entry", "label"),
    [
        ({"reached": 3, "kills": [{"line": 1}]}, "proven"),
        ({"reached": 3, "kills": []}, "unproven"),
        ({"reached": 0, "kills": []}, "unproven: not reached"),
    ],
)
def test_label_comes_from_the_kill_list_alone(entry: dict[str, Any], label: str) -> None:
    assert proof_report.label_of(entry) == label


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_sample_spreads_the_cap_over_every_operator_class() -> None:
    source = (
        "def f(a, b, c, d, e, g):\n"
        "    x = a >= b and c <= d or e == g\n"
        "    y = a != b and c or d\n"
        "    if x:\n        return y\n"
        "    return x\n"
    )
    sites = proof_report.probe.mutation_sites(source)
    classes = {s.operator for s in sites}
    chosen = proof_report.sample_sites(sites, len(classes))
    assert len(classes) == 3
    assert {s.operator for s in chosen} == classes


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_failing_scenarios_are_read_from_behaves_plain_summary() -> None:
    output = (
        "    Given the number 9 is small ... failed in 0.000s\n"
        "ASSERT FAILED: \n\n\n"
        "Failing scenarios:\n"
        "  features/x.feature:2  red one\n"
        "  features/x.feature:11  out -- @1.2 \n\n"
        "0 features passed, 1 failed, 0 skipped\n"
    )
    assert proof_report.parse_failed_scenarios(output) == ["features/x.feature:11", "features/x.feature:2"]
    assert proof_report.parse_failed_scenarios("1 scenario passed, 0 failed\n") == []


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_failing_node_ids_are_read_from_the_short_summary_and_a_file_error_names_its_tests() -> None:
    known = {"tests/unit/test_a.py::test_x[a - b]", "tests/unit/test_a.py::test_y", "tests/unit/test_b.py::test_z"}
    output = "FAILED tests/unit/test_a.py::test_x[a - b] - assert 1 == 2\nERROR tests/unit/test_b.py\nPASSED nothing\n"
    assert proof_report.parse_failed_ids(output, known) == [
        "tests/unit/test_a.py::test_x[a - b]",
        "tests/unit/test_b.py::test_z",
    ]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_baseline_red_test_is_dropped_listed_and_the_module_still_probed(tiny: _Run) -> None:
    module = tiny.report["modules"]["mixed.py"]
    assert module["status"] == "probed"
    assert module["baseline_red"] == {"unit": [_RED]}
    assert tiny.report["tests"][_RED]["label"] == "unproven: baseline red"
    assert tiny.report["tests"]["tests/unit/test_mixed.py::test_inc_green"]["label"] == "proven"


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_kill_that_does_not_reproduce_is_flaky_and_not_a_kill(tiny: _Run) -> None:
    mutants = tiny.report["modules"]["flaky_mod.py"]["mutants"]
    entry = tiny.report["tests"][_FLAKY]
    assert [m["verdict"] for m in mutants] == ["flaky"]
    assert mutants[0]["flaky_by"]["unit"] == [_FLAKY]
    assert entry["kills"] == []
    assert len(entry["flaky"]) == 1
    assert entry["label"] == "unproven"


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_covering_set_over_the_cap_runs_an_even_pick_and_labels_the_rest_not_run(tiny: _Run) -> None:
    swap = next(m for m in tiny.capped["modules"]["many.py"]["mutants"] if m["operator"] == "swap")
    unit = swap["tiers"]["unit"]
    assert (unit["covering"], unit["ran"], unit["capped"]) == (4, 2, True)
    assert swap["killed_by"]["unit"] == [f"{_MANY}a", f"{_MANY}c"]
    tests = tiny.capped["tests"]
    assert {tests[f"{_MANY}{n}"]["label"] for n in "ac"} == {"proven"}
    assert {tests[f"{_MANY}{n}"]["label"] for n in "bd"} == {"unproven: not run (capped)"}


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_survivors_are_listed_per_tier_as_well_as_across_tiers(tiny: _Run) -> None:
    module = tiny.report["modules"]["calc.py"]
    assert module["survivors"] == []
    assert module["survivors_by_tier"]["unit"] == []
    assert [(s["operator"], s["replacement"]) for s in module["survivors_by_tier"]["integration"]] == [
        ("force-branch", "True")
    ]


# --- the shared unmutated-baseline verdict cache ---------------------------------------------------

_SHARED = "tests/unit/test_shared.py::test_shared"
_ONLY_A = "tests/unit/test_a.py::test_only_a"
_ONLY_B = "tests/unit/test_b.py::test_only_b"


def _baseline(
    monkeypatch: pytest.MonkeyPatch,
    ids: list[str],
    red: set[str],
    cache: Path | None,
    fingerprint: str = "tree-1",
) -> tuple[list[list[str]], dict[str, list[str]], str | None]:
    """One module's baseline check over a fake runner: (the id lists run, red tests, skip reason)."""
    calls: list[list[str]] = []

    def fake_run_tier(tier: str, run_ids: list[str], settings: Any, timeout: int) -> dict[str, Any]:
        calls.append(list(run_ids))
        failed = sorted(i for i in run_ids if i in red)
        return {"verdict": "caught" if failed else "survived", "failed": failed, "seconds": 0}

    monkeypatch.setattr(proof_report, "run_tier", fake_run_tier)
    settings = proof_report.Settings(
        ("unit",), 1, 1, 1, 0, lambda line: None, baseline_cache=cache, fingerprint=fingerprint
    )
    red_found, reason = proof_report.baseline_check(("unit",), {"pytest": {"1": list(ids)}}, settings)
    return calls, red_found, reason


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_second_module_baseline_runs_only_the_ids_the_first_did_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "baseline.json"
    first, _, _ = _baseline(monkeypatch, [_ONLY_A, _SHARED], set(), cache)
    second, red, reason = _baseline(monkeypatch, [_ONLY_B, _SHARED], set(), cache)
    assert first == [[_ONLY_A, _SHARED]]
    assert second == [[_ONLY_B]]
    assert (red, reason) == ({}, None)


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_cached_red_test_is_still_baseline_red_for_the_next_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = tmp_path / "baseline.json"
    _baseline(monkeypatch, [_ONLY_A, _SHARED], {_SHARED}, cache)
    calls, red, reason = _baseline(monkeypatch, [_ONLY_B, _SHARED], {_SHARED}, cache)
    assert calls == [[_ONLY_B], [_ONLY_B]]
    assert red == {"unit": [_SHARED]}
    assert reason is None


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_changed_fingerprint_discards_the_cached_verdicts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = tmp_path / "baseline.json"
    _baseline(monkeypatch, [_SHARED], set(), cache, fingerprint="tree-1")
    calls, _, _ = _baseline(monkeypatch, [_SHARED], set(), cache, fingerprint="tree-2")
    assert calls == [[_SHARED]]
    assert json.loads(cache.read_text(encoding="utf-8"))["fingerprint"] == "tree-2"


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_without_a_cache_every_module_runs_its_whole_covering_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, _, _ = _baseline(monkeypatch, [_ONLY_A, _SHARED], {_SHARED}, None)
    second, _, _ = _baseline(monkeypatch, [_ONLY_B, _SHARED], {_SHARED}, None)
    assert first == [[_ONLY_A, _SHARED], [_ONLY_A]]
    assert second == [[_ONLY_B, _SHARED], [_ONLY_B]]
    assert list(tmp_path.iterdir()) == []


# --- replaying a recorded sample against a reduced test set ----------------------------------------------


def _probe_calc(
    root: Path, monkeypatch: pytest.MonkeyPatch, max_mutants: int, ran: list[list[str]] | None = None, **extra: Any
) -> dict[str, Any]:
    """probe_module over calc.py with a fake runner that kills nothing; `ran` collects every id list run."""
    monkeypatch.chdir(root)
    monkeypatch.setattr(proof_report, "SRC_PREFIX", f"src/{_PKG}")

    def fake_run_tier(tier: str, ids: list[str], settings: Any, timeout: int) -> dict[str, Any]:
        if ran is not None:
            ran.append(list(ids))
        return {"verdict": "survived", "failed": [], "seconds": 0}

    monkeypatch.setattr(proof_report, "run_tier", fake_run_tier)
    log = extra.pop("log", lambda line: None)
    settings = proof_report.Settings(("unit",), max_mutants, 1, 1, 0, log, **extra)
    cover = {"pytest": {str(n): [_BOUNDARY, _SMALL] for n in range(1, 5)}}
    return proof_report.probe_module("calc.py", cover, settings, {})  # type: ignore[no-any-return]


def _keys(entry: dict[str, Any]) -> list[dict[str, Any]]:
    return [m["key"] for m in entry["mutants"]]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_keys_recorded_by_one_run_replay_the_same_mutants(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _project(tmp_path)
    sampled = _probe_calc(tmp_path, monkeypatch, 2)
    keys = _keys(sampled)
    replayed = _probe_calc(tmp_path, monkeypatch, 1, mutants_from={"calc.py": keys})
    assert len(keys) == 2
    assert _keys(replayed) == keys
    assert [m["operator"] for m in replayed["mutants"]] == [m["operator"] for m in sampled["mutants"]]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_run_without_the_replay_flags_samples_as_before(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _project(tmp_path)
    entry = _probe_calc(tmp_path, monkeypatch, 3)
    sites = proof_report.probe.mutation_sites((tmp_path / _CALC).read_text(encoding="utf-8"))
    expected = [proof_report.site_key(s) for s in proof_report.sample_sites(sites, 3)]
    assert expected
    assert _keys(entry) == expected


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_key_matching_no_site_refuses_before_any_mutation_and_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _project(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(proof_report, "SRC_PREFIX", f"src/{_PKG}")
    (tmp_path / "map.json").write_text("{}", encoding="utf-8")
    stale = {"line": 99, "col": 4, "operator": "swap", "replacement": ">>>"}
    (tmp_path / "keys.json").write_text(json.dumps({"calc.py": [stale]}), encoding="utf-8")
    argv = [
        "run",
        "--modules",
        "calc.py",
        "--tiers",
        "unit",
        "--test-map",
        "map.json",
        "--out",
        "r.json",
        "--allow-no-model",
    ]
    code = proof_report.main([*argv, "--mutants-from", "keys.json"])
    err = capsys.readouterr().err
    assert code != 0
    assert "calc.py" in err
    assert ">>>" in err
    assert not (tmp_path / "r.json").exists()
    assert (tmp_path / _CALC).read_text(encoding="utf-8") == _FILES[_CALC]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_excluded_tests_never_reach_the_runner_and_unknown_ids_are_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _project(tmp_path)
    ran: list[list[str]] = []
    logged: list[str] = []
    _probe_calc(
        tmp_path,
        monkeypatch,
        2,
        ran,
        exclude=frozenset({_SMALL}),
        known=frozenset({_BOUNDARY, _SMALL}),
        log=logged.append,
    )
    reached = {i for ids in ran for i in ids}
    assert ran
    assert reached == {_BOUNDARY}
    assert any(_SMALL in line for line in logged)


# --- the baseline runs only what the sampled mutants will run ----------------------------------------------

_WIDE_IDS = [f"tests/unit/test_wide.py::test_{n}" for n in range(8)]


def _probe_wide(
    root: Path, monkeypatch: pytest.MonkeyPatch, cap: int
) -> tuple[list[tuple[int, list[str]]], dict[str, Any]]:
    """probe_module over calc.py, every line covered by eight tests; the fake runner records (timeout, ids)."""
    monkeypatch.chdir(root)
    monkeypatch.setattr(proof_report, "SRC_PREFIX", f"src/{_PKG}")
    runs: list[tuple[int, list[str]]] = []

    def fake_run_tier(tier: str, ids: list[str], settings: Any, timeout: int) -> dict[str, Any]:
        runs.append((timeout, list(ids)))
        return {"verdict": "survived", "failed": [], "seconds": 0}

    monkeypatch.setattr(proof_report, "run_tier", fake_run_tier)
    settings = proof_report.Settings(("unit",), 3, 11, 22, 0, lambda line: None, max_covering=cap)
    cover = {"pytest": {str(n): list(_WIDE_IDS) for n in range(1, 5)}}
    entry = proof_report.probe_module("calc.py", cover, settings, {})
    return runs, entry


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_baseline_receives_only_the_union_of_the_sampled_mutants_capped_picks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _project(tmp_path)
    runs, entry = _probe_wide(tmp_path, monkeypatch, 2)
    baseline = [ids for timeout, ids in runs if timeout == 22]
    mutant_ids = {i for timeout, ids in runs if timeout == 11 for i in ids}
    assert entry["status"] == "probed"
    assert baseline
    assert mutant_ids
    assert set(baseline[0]) == mutant_ids
    assert len(baseline[0]) < len(_WIDE_IDS)


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_mutant_record_keeps_the_full_covering_count_and_is_capped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _project(tmp_path)
    _, entry = _probe_wide(tmp_path, monkeypatch, 2)
    records = [m for m in entry["mutants"] if m["verdict"] != "invalid"]
    assert records
    assert {(m["tiers"]["unit"]["covering"], m["tiers"]["unit"]["ran"]) for m in records} == {(8, 2)}
    assert {m["capped"] for m in records} == {True}


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_a_timed_out_mutant_records_the_ids_that_ran(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _project(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(proof_report, "SRC_PREFIX", f"src/{_PKG}")

    def fake_run_tier(tier: str, ids: list[str], settings: Any, timeout: int) -> dict[str, Any]:
        verdict = "hang" if timeout == 11 else "survived"
        return {"verdict": verdict, "failed": [], "seconds": 0}

    monkeypatch.setattr(proof_report, "run_tier", fake_run_tier)
    settings = proof_report.Settings(("unit",), 3, 11, 22, 0, lambda line: None, max_covering=2)
    cover = {"pytest": {str(n): list(_WIDE_IDS) for n in range(1, 5)}}
    entry = proof_report.probe_module("calc.py", cover, settings, {})
    records = [m for m in entry["mutants"] if m["verdict"] != "invalid"]
    assert records
    assert {m["verdict"] for m in records} == {"hang"}
    assert [m["killed_by"]["unit"] for m in records] == [[] for _ in records]
    ran = [m["tiers"]["unit"]["ran_ids"] for m in records]
    assert {len(ids) for ids in ran} == {2}
    assert {i for ids in ran for i in ids} <= set(_WIDE_IDS)


# --- `--modules guarantees` ----------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_a_guarantee_folder_expands_to_its_modules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _project(tmp_path)
    for rel in ("sub/__init__.py", "sub/a.py", "sub/deep/b.py", "sub/notes.txt"):
        (tmp_path / "src" / _PKG / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "src" / _PKG / rel).write_text("", encoding="utf-8")
    guarantees = tmp_path / "g.yml"
    guarantees.write_text("guarantees:\n  - id: G\n    modules: [sub, calc.py]\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(proof_report, "SRC_PREFIX", f"src/{_PKG}")
    expanded = (["sub/a.py", "sub/deep/b.py", "calc.py"], None)
    assert proof_report.resolve_modules("guarantees", guarantees) == expanded
    assert proof_report.resolve_modules("sub,calc.py", guarantees) == expanded


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_the_shipped_guarantees_file_resolves(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(_SCRIPTS.parent)
    monkeypatch.setattr(proof_report, "SRC_PREFIX", "src/reporails_cli")
    modules, error = proof_report.resolve_modules("guarantees", proof_report._DEFAULT_GUARANTEES)
    assert error is None
    assert "core/xray/session.py" in modules
    assert "core/eventbus/dispatcher.py" in modules


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_resume_reruns_a_skipped_module_and_keeps_a_probed_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _project(tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(proof_report, "SRC_PREFIX", f"src/{_PKG}")
    (tmp_path / "map.json").write_text("{}", encoding="utf-8")
    kept = {"status": "probed", "marker": "kept", "sites": 3, "sampled": 3, "kill_rate": {}, "model": False}
    (tmp_path / "r.json").write_text(
        json.dumps({"modules": {"calc.py": kept, "mixed.py": {"status": "skipped", "reason": "x"}}, "tests": {}}),
        encoding="utf-8",
    )
    probed: list[str] = []

    def fake_probe_module(rel: str, cover: Any, settings: Any, tests: Any) -> dict[str, Any]:
        probed.append(rel)
        return {"status": "probed", "marker": "fresh", "sites": 1, "sampled": 1, "kill_rate": {}}

    monkeypatch.setattr(proof_report, "probe_module", fake_probe_module)
    monkeypatch.setattr(proof_report, "write_report", lambda *args: None)
    argv = [
        "run",
        "--modules",
        "calc.py,mixed.py",
        "--tiers",
        "unit",
        "--test-map",
        "map.json",
        "--out",
        "r.json",
        "--allow-no-model",
    ]
    assert proof_report.main([*argv, "--resume"]) == 0
    assert probed == ["mixed.py"]


# --- the test processes a proof run starts do not outlive it ------------------------------------

_LINUX = sys.platform.startswith("linux")
# the command (`sh`) starts a grandchild `sleep 60`, writes both pids, then becomes a `sleep 60` itself
_TREE = 'sleep 60 & echo "$$ $!" > "$PIDS"; exec sleep 60'


def _running(pid: int) -> bool:
    """True while `pid` exists and is not a zombie (a killed orphan waits a moment for its reaper)."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"


def _pids(path: Path, within: float) -> list[int]:
    deadline = time.monotonic() + within
    while time.monotonic() < deadline:
        text = path.read_text() if path.exists() else ""
        if len(text.split()) == 2:
            return [int(p) for p in text.split()]
        time.sleep(0.05)
    raise AssertionError(f"the command never wrote its pids to {path}")


def _still_running_after(pids: list[int], seconds: float) -> list[int]:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and any(_running(p) for p in pids):
        time.sleep(0.05)
    return [p for p in pids if _running(p)]


def _reap(pids: list[int]) -> None:
    """Stop the processes this test started, should the code under test have left them running."""
    for pid in pids:
        if _running(pid):
            os.kill(pid, signal.SIGKILL)


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.skipif(not _LINUX, reason="reads process state from /proc")
def test_a_hung_test_run_is_a_hang_and_its_whole_process_tree_is_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pids_file = tmp_path / "pids"
    monkeypatch.setenv("PIDS", str(pids_file))
    monkeypatch.setattr(proof_report.probe, "_pytest_cmd", lambda: ["sh", "-c", _TREE, "sh"])
    pids: list[int] = []
    try:
        result = proof_report.run_pytest(["tests/unit/test_x.py::test_y"], timeout=1, test_timeout=0)
        pids = _pids(pids_file, within=1)
        assert result["verdict"] == "hang"
        assert _still_running_after(pids, 3) == []
    finally:
        _reap(pids)


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.skipif(not _LINUX, reason="reads process state from /proc")
def test_a_stopped_proof_run_stops_the_test_process_tree_it_started(tmp_path: Path) -> None:
    pids_file = tmp_path / "pids"
    runner = (
        "import importlib.util, sys\n"
        f"spec = importlib.util.spec_from_file_location('proof_report', {str(_SCRIPTS / 'proof_report.py')!r})\n"
        "pr = importlib.util.module_from_spec(spec)\n"
        "sys.modules['proof_report'] = pr\n"
        "spec.loader.exec_module(pr)\n"
        f"pr.probe._pytest_cmd = lambda: ['sh', '-c', {_TREE!r}, 'sh']\n"
        "pr.run_pytest(['t.py::t'], timeout=60, test_timeout=0)\n"
    )
    proof = subprocess.Popen([sys.executable, "-c", runner], env={**os.environ, "PIDS": str(pids_file)})
    pids: list[int] = []
    try:
        pids = _pids(pids_file, within=30)
        proof.send_signal(signal.SIGTERM)
        proof.wait(timeout=10)
        assert _still_running_after(pids, 3) == []
    finally:
        if proof.poll() is None:
            proof.kill()
            proof.wait()
        _reap(pids)


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.skipif(not _LINUX, reason="runs a POSIX shell")
def test_a_finished_command_returns_its_output_and_exit_code_unchanged() -> None:
    done = proof_report.run_test_command(["sh", "-c", "printf 'a\\n b'; printf err >&2; exit 3"], 30, dict(os.environ))
    assert done is not None
    assert (done.returncode, done.stdout, done.stderr) == (3, "a\n b", "err")


# --- the committed report: written by the tool, read back by the tool ---------------------------

# the shape of a record in tests/proof/report.json before the tool wrote it: no `status`, no `reached`
_FOREIGN = {
    "modules": {
        "core/classify/generic_type.py": {
            "model": {"behave": False, "integration": True, "unit": True},
            "sites": 30,
            "tiers": {"unit": {"killed": 10, "planted": 10}},
        }
    },
    "tests": {"tests/unit/test_a.py::test_a": {"kills": [], "label": "proven", "tier": "unit"}},
}


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_a_report_the_tool_wrote_renders_and_merges_with_another_lane(tiny: _Run, tmp_path: Path) -> None:
    lanes = [str(tiny.root / "report.json"), str(tiny.root / "capped/report.json")]
    merged = tmp_path / "report.json"
    assert proof_report.main(["report", "--in", *lanes, "--out", merged.as_posix()]) == 0
    report = json.loads(merged.read_text(encoding="utf-8"))
    assert {"calc.py", "many.py"} <= set(report["modules"])
    assert report["tests"][_BOUNDARY]["label"] == "proven"
    summary = tmp_path / "again.md"
    assert proof_report.main(["render", "--in", merged.as_posix(), "--out", summary.as_posix()]) == 0
    assert summary.read_text(encoding="utf-8") == (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "| calc.py |" in summary.read_text(encoding="utf-8")


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_a_report_without_the_model_marks_its_rates_as_a_lower_bound(tiny: _Run) -> None:
    probed = [m for m in tiny.report["modules"].values() if m["status"] == "probed"]
    assert probed
    assert all(m["model"] is False for m in probed)
    summary = proof_report.render_summary(tiny.report)
    assert "`*` marks a rate measured without the bundled model" in summary


# --- lane outputs: the shape the probe writes, trimmed to the fields the merge reads -----------------

_LANE_MODULE = "core/thing.py"


def _killer(tier: str, line: int) -> str:
    return {
        "unit": f"tests/unit/test_thing.py::test_l{line}",
        "integration": f"tests/integration/test_thing.py::test_l{line}",
        "behave": f"tests/behave/thing.feature:{line}",
    }[tier]


def _mutant(
    line: int, outcomes: dict[str, str], verdict: str | None = None, col: int = 4, module: str = _LANE_MODULE
) -> dict[str, Any]:
    """A mutant record as `probe_mutant` writes it: one covering test per tier, killing when `caught`."""
    caught = {t: v == "caught" for t, v in outcomes.items()}
    return {
        "module": module,
        "line": line,
        "col": col,
        "operator": "swap",
        "original": ">=",
        "replacement": ">",
        "key": {"col": col, "line": line, "operator": "swap", "replacement": ">"},
        "killed_by": {t: [_killer(t, line)] if c else [] for t, c in caught.items()},
        "flaky_by": {t: [] for t in outcomes},
        "covering": {t: [_killer(t, line)] for t in outcomes},
        "capped_out": {t: [] for t in outcomes},
        "tiers": {
            t: {"verdict": v, "covering": 1, "ran": 1, "capped": False, "seconds": 1.0} for t, v in outcomes.items()
        },
        "verdict": verdict or ("caught" if any(caught.values()) else "survived"),
        "capped": False,
        "uncovered": False,
    }


def _write_lane(
    path: Path,
    mutants: list[dict[str, Any]],
    tiers: tuple[str, ...],
    model: bool = True,
    rates: dict[str, Any] | None = None,
) -> Path:
    """One probe lane's output: the module record and the per-test entries the probe derives from `mutants`.

    `rates` is the lane's recorded `kill_rate` for a run the tool's own tally cannot rebuild (a hung tier that
    left no entry on its mutant).
    """
    tests: dict[str, Any] = {}
    for record in mutants:
        proof_report._credit(tests, record)
    kept = [{k: v for k, v in m.items() if k not in ("covering", "capped_out")} for m in mutants]
    name = mutants[0]["module"]
    module = {
        "status": "probed",
        "sites": 35,
        "sampled": len(mutants),
        "invalid": 0,
        "baseline_red": {},
        "kill_rate": rates if rates is not None else proof_report.kill_rates(mutants, tiers),
        "per_operator": proof_report.probe._summary(mutants),
        "survivors": [proof_report._survivor(m) for m in mutants if m["verdict"] == "survived"],
        "survivors_by_tier": {t: [] for t in tiers}
        if rates is not None
        else proof_report.survivors_by_tier(mutants, tiers),
        "mutants": kept,
        "seconds": 3.0,
        "model": model,
    }
    report = {
        "generated": "2026-12-02 00:00:00",
        "tiers": list(tiers),
        "max_mutants": 10,
        "modules": {name: module},
        "tests": proof_report.label_tests(tests, {}),
    }
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def _merge(tmp_path: Path, *inputs: Path, extra: tuple[str, ...] = ()) -> dict[str, Any]:
    out = tmp_path / "merged.json"
    assert proof_report.main(["report", "--in", *map(str, inputs), "--out", str(out), *extra]) == 0
    result: dict[str, Any] = json.loads(out.read_text(encoding="utf-8"))
    return result


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize(
    ("ui_model", "bh_model", "merged_model"), [(True, True, True), (True, False, False), (False, True, False)]
)
def test_a_module_measured_on_disjoint_tiers_by_two_lanes_is_combined_into_one_record(
    tmp_path: Path, ui_model: bool, bh_model: bool, merged_model: bool
) -> None:
    ui = _write_lane(
        tmp_path / "ui.json",
        [
            _mutant(1, {"unit": "caught", "integration": "survived"}),
            _mutant(2, {"unit": "survived", "integration": "survived"}),
            _mutant(3, {"unit": "survived", "integration": "caught"}),
        ],
        ("unit", "integration"),
        model=ui_model,
    )
    bh = _write_lane(
        tmp_path / "bh.json",
        [_mutant(2, {"behave": "caught"}), _mutant(3, {"behave": "survived"})],
        ("behave",),
        bh_model,
    )
    merged = _merge(tmp_path, ui, bh)
    module = merged["modules"][_LANE_MODULE]
    assert module["kill_rate"] == {
        "unit": {"killed": 1, "planted": 3},
        "integration": {"killed": 1, "planted": 3},
        "behave": {"killed": 1, "planted": 2},
        "any": {"killed": 3, "planted": 3, "survived_capped": 0},
    }
    assert (module["sampled"], module["survivors"], module["model"]) == (3, [], merged_model)
    assert sorted(merged["tiers"]) == ["behave", "integration", "unit"]
    assert merged["tests"][_killer("behave", 2)]["label"] == "proven"
    assert merged["tests"][_killer("behave", 3)]["label"] == "unproven"
    assert merged["tests"][_killer("unit", 1)]["label"] == "proven"
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert ("`*` marks a rate" in summary) is (not merged_model)


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize("order", [("first", "rerun"), ("rerun", "first")])
def test_a_tier_two_lanes_measured_is_merged_per_mutant_and_the_note_names_both_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], order: tuple[str, str]
) -> None:
    lanes = {
        "first": _write_lane(
            tmp_path / "first.json",
            [_mutant(1, {"unit": "caught"}), _mutant(2, {"unit": "survived"})],
            ("unit",),
        ),
        "rerun": _write_lane(
            tmp_path / "rerun.json",
            [_mutant(2, {"unit": "caught"}), _mutant(3, {"unit": "survived"})],
            ("unit",),
        ),
    }
    merged = _merge(tmp_path, *(lanes[name] for name in order))
    module = merged["modules"][_LANE_MODULE]
    assert module["kill_rate"]["unit"] == {"killed": 2, "planted": 3}
    assert module["kill_rate"]["any"] == {"killed": 2, "planted": 3, "survived_capped": 0}
    assert module["sampled"] == 3
    assert [merged["tests"][_killer("unit", n)]["label"] for n in (1, 2, 3)] == ["proven", "proven", "unproven"]
    notes = [line for line in capsys.readouterr().err.splitlines() if _LANE_MODULE in line]
    assert len(notes) == 1
    assert "unit" in notes[0]
    assert "first.json" in notes[0]
    assert "rerun.json" in notes[0]
    assert "2/3" in notes[0]


_EXCLUSIONS = "core/discovery/exclusions.py"


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_a_one_mutant_replay_of_a_hung_tier_joins_the_ten_mutant_tier_it_replays(tmp_path: Path) -> None:
    # the exclusions module of a probe lane whose first mutant hung its integration run, and the replay of
    # that one mutant (integration survived), both as the probe recorded them: the hung tier left no entry.
    def mutant(line: int, col: int, outcomes: dict[str, str], verdict: str | None = None) -> dict[str, Any]:
        return _mutant(line, outcomes, verdict, col, _EXCLUSIONS)

    both = {"integration": "survived", "unit": "survived"}
    all_caught = {"integration": "caught", "unit": "caught"}
    ui_mutants = [
        mutant(23, 4, {"unit": "survived"}, verdict="hang"),
        mutant(24, 31, both),
        mutant(52, 4, both),
        mutant(53, 11, both),
        mutant(66, 11, {"integration": "uncovered", "unit": "caught"}),
        mutant(76, 7, both),
        mutant(113, 4, all_caught),
        mutant(113, 7, all_caught),
        mutant(113, 12, all_caught),
        mutant(157, 8, {"integration": "uncovered", "unit": "caught"}),
    ]
    recorded = {
        "any": {"killed": 6, "planted": 10, "survived_capped": 0},
        "integration": {"killed": 4, "planted": 10},
        "unit": {"killed": 5, "planted": 10},
    }
    ui = _write_lane(tmp_path / "ui.json", ui_mutants, ("unit", "integration"), rates=recorded)
    replay = _write_lane(tmp_path / "replay.json", [mutant(23, 4, {"integration": "survived"})], ("integration",))
    merged = _merge(tmp_path, ui, replay)
    module = merged["modules"][_EXCLUSIONS]
    assert module["kill_rate"] == {
        "unit": {"killed": 5, "planted": 10},
        "integration": {"killed": 3, "planted": 10},
        "any": {"killed": 5, "planted": 10, "survived_capped": 0},
    }
    assert module["sampled"] == 10
    assert [m["verdict"] for m in module["mutants"] if m["line"] == 23] == ["survived"]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_live_ids_restrict_the_report_to_the_collected_tests_and_label_the_unseen_ones(tmp_path: Path) -> None:
    ui = _write_lane(
        tmp_path / "ui.json",
        [
            _mutant(1, {"unit": "caught", "integration": "survived"}),
            _mutant(2, {"unit": "survived", "integration": "survived"}),
        ],
        ("unit", "integration"),
    )
    bh = _write_lane(tmp_path / "bh.json", [_mutant(1, {"behave": "caught"})], ("behave",))
    live = tmp_path / "live.txt"
    new_unit = "tests/unit/test_new.py::test_fresh"
    new_integration = "tests/integration/test_new.py::test_fresh_flow"
    live.write_text(
        "\n".join(
            [
                _killer("unit", 1),
                _killer("integration", 1),
                new_unit,
                new_integration,
                "",
                "4 tests collected in 0.10s",
            ]
        ),
        encoding="utf-8",
    )
    merged = _merge(tmp_path, ui, bh, extra=("--live", str(live)))
    labels = {test_id: (e["tier"], e["label"]) for test_id, e in merged["tests"].items()}
    assert labels == {
        _killer("unit", 1): ("unit", "proven"),
        _killer("integration", 1): ("integration", "unproven"),
        _killer("behave", 1): ("behave", "proven"),
        new_unit: ("unit", "unproven: not reached"),
        new_integration: ("integration", "unproven: not reached"),
    }


# --- behave ids recorded on one tree, reconciled onto the live collection of a later tree --------------

_FEATURE = "tests/behave/thing.feature"
# the probe tree: `kept one` at line 3, `deleted later` at 6, the outline rows `1` and `2` at 14 and 15
_FEATURE_AT_PROBE = """Feature: thing

  Scenario: kept one
    Given a step

  Scenario: deleted later
    Given a step

  Scenario Outline: row <n>
    Given a step <n>

    Examples:
      | n |
      | 1 |
      | 2 |
"""
# the live tree: lines inserted above, `deleted later` gone, `brand new` at 5, `kept one` at 8, the rows
# `0`, `1` and `2` at 16, 17 and 18
_FEATURE_LIVE = """Feature: thing
  A description line.
  Another description line.

  Scenario: brand new
    Given a step

  Scenario: kept one
    Given a step

  Scenario Outline: row <n>
    Given a step <n>

    Examples:
      | n |
      | 0 |
      | 1 |
      | 2 |
"""
_STEPS = """from behave import given

@given("a step")
def step_plain(context):
    pass

@given("a step {n}")
def step_n(context, n):
    pass
"""


def _behave_id(line: int) -> str:
    return f"{_FEATURE}:{line}"


def _behave_mutant(line: int, scenario: int, outcome: str) -> dict[str, Any]:
    """A behave-tier mutant record on `line` whose one covering scenario is the one at `scenario`."""
    record = _mutant(line, {"behave": outcome})
    record["killed_by"] = {"behave": [_behave_id(scenario)] if outcome == "caught" else []}
    record["covering"] = {"behave": [_behave_id(scenario)]}
    return record


def _commit_feature(root: Path, text: str) -> str:
    (root / _FEATURE).write_text(text, encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "feature")
    head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
    return head.stdout.strip()


@pytest.fixture
def feature_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str, str]:
    """A git repo holding the feature at the probe tree, then at the live tree (checked out), with the live
    collection `behave --dry-run --format json` writes for it in `live.json`; the two commit ids."""
    root = tmp_path / "repo"
    (root / "tests/behave/steps").mkdir(parents=True)
    (root / "tests/behave/steps/steps.py").write_text(_STEPS, encoding="utf-8")
    _git(root, "init", "-q")
    probe_rev = _commit_feature(root, _FEATURE_AT_PROBE)
    live_rev = _commit_feature(root, _FEATURE_LIVE)
    behave = Path(sys.executable).parent / "behave"
    cmd = [str(behave), "--dry-run", "--no-summary", "--format", "json", "-o", "live.json", "tests/behave"]
    subprocess.run(cmd, cwd=root, check=True, capture_output=True)
    monkeypatch.chdir(root)
    return root, probe_rev, live_rev


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_recorded_behave_ids_move_to_their_live_scenarios_and_keep_their_kills(
    feature_repo: tuple[Path, str, str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, probe_rev, live_rev = feature_repo
    old = _write_lane(
        tmp_path / "old.json",
        [
            _behave_mutant(1, 3, "caught"),  # `kept one`
            _behave_mutant(2, 6, "caught"),  # `deleted later`
            _behave_mutant(3, 14, "caught"),  # outline row `1`
            _behave_mutant(4, 15, "survived"),  # outline row `2`
        ],
        ("behave",),
    )
    new = _write_lane(tmp_path / "new.json", [_behave_mutant(5, 8, "caught")], ("behave",))  # `kept one`, live
    extra = ("--probe-tree", probe_rev, "--tree", f"{new}={live_rev}", "--live-behave", str(root / "live.json"))
    merged = _merge(tmp_path, old, new, extra=extra)
    tests = merged["tests"]
    labels = {test_id: (e["tier"], e["label"]) for test_id, e in tests.items()}
    assert labels == {
        _behave_id(5): ("behave", "unproven: not reached"),
        _behave_id(8): ("behave", "proven"),
        _behave_id(16): ("behave", "unproven: not reached"),
        _behave_id(17): ("behave", "proven"),
        _behave_id(18): ("behave", "unproven"),
    }
    assert sorted(k["line"] for k in tests[_behave_id(8)]["kills"]) == [1, 5]
    assert [k["line"] for k in tests[_behave_id(17)]["kills"]] == [3]
    killed_by = {m["line"]: m["killed_by"]["behave"] for m in merged["modules"][_LANE_MODULE]["mutants"]}
    assert killed_by == {1: [_behave_id(8)], 2: [], 3: [_behave_id(17)], 4: [], 5: [_behave_id(8)]}
    dropped = [line for line in capsys.readouterr().err.splitlines() if _behave_id(6) in line]
    assert len(dropped) == 1
    assert "deleted later" in dropped[0]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize(
    ("recorded", "rev", "named"),
    [
        (_behave_id(4), "probe", "thing.feature:4"),  # a step line, not a scenario or an examples row
        (_behave_id(13), "probe", "thing.feature:13"),  # the examples header row
        ("tests/behave/gone.feature:3", "probe", "gone.feature:3"),  # no such file at that tree
        (_behave_id(3), "no-such-rev", "no-such-rev"),  # a rev git cannot resolve
        (_behave_id(3), None, "old.json"),  # behave ids, and no tree for the input
    ],
)
def test_a_recorded_behave_id_that_does_not_resolve_at_its_tree_is_refused(
    feature_repo: tuple[Path, str, str],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    recorded: str,
    rev: str | None,
    named: str,
) -> None:
    root, probe_rev, _ = feature_repo
    record = _mutant(1, {"behave": "caught"})
    record["killed_by"] = {"behave": [recorded]}
    record["covering"] = {"behave": [recorded]}
    lane = _write_lane(tmp_path / "old.json", [record], ("behave",))
    tree = [] if rev is None else ["--probe-tree", probe_rev if rev == "probe" else rev]
    out = tmp_path / "r.json"
    argv = ["report", "--in", str(lane), "--out", str(out), "--live-behave", str(root / "live.json"), *tree]
    assert proof_report.main(argv) != 0
    assert named in capsys.readouterr().err
    assert not out.exists()


def _unit_lane(path: Path) -> Path:
    """Three planted mutants on the unit tier: lines 1 and 2 killed, line 3 survived."""
    return _write_lane(
        path,
        [_mutant(1, {"unit": "caught"}), _mutant(2, {"unit": "caught"}), _mutant(3, {"unit": "survived"})],
        ("unit",),
    )


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_unit_rate_on_behaves_sample_counts_only_the_mutants_behave_ran(tmp_path: Path) -> None:
    ui = _unit_lane(tmp_path / "ui.json")
    bh = _write_lane(
        tmp_path / "bh.json", [_mutant(2, {"behave": "caught"}), _mutant(3, {"behave": "caught"})], ("behave",)
    )
    merged = _merge(tmp_path, ui, bh)
    module = merged["modules"][_LANE_MODULE]
    assert module["unit_on_behave_sample"] == {"killed": 1, "planted": 2}
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "| module | sampled | unit | behave | unit on behave's sample | any |" in summary
    assert f"| {_LANE_MODULE} | 3 | 2/3 | 2/2 | 1/2 | 3/3 |" in summary


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_unit_rate_on_behaves_sample_is_a_dash_when_behave_ran_nothing(tmp_path: Path) -> None:
    merged = _merge(tmp_path, _unit_lane(tmp_path / "ui.json"))
    assert merged["modules"][_LANE_MODULE]["unit_on_behave_sample"] == {"killed": 0, "planted": 0}
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert f"| {_LANE_MODULE} | 3 | 2/3 | - | 2/3 |" in summary


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_a_live_file_naming_no_test_id_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    lane = _write_lane(tmp_path / "lane.json", [_mutant(1, {"unit": "caught"})], ("unit",))
    live = tmp_path / "live.txt"
    live.write_text("no tests ran in 0.01s\n", encoding="utf-8")
    argv = ["report", "--in", str(lane), "--out", str(tmp_path / "r.json"), "--live", str(live)]
    assert proof_report.main(argv) != 0
    assert str(live) in capsys.readouterr().err
    assert not (tmp_path / "r.json").exists()


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_render_and_resume_refuse_a_report_of_an_unknown_schema_naming_the_key(
    tiny: _Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    foreign = tmp_path / "foreign.json"
    foreign.write_text(json.dumps(_FOREIGN), encoding="utf-8")
    assert proof_report.main(["render", "--in", str(foreign), "--out", str(tmp_path / "x.md")]) != 0
    assert "'status'" in capsys.readouterr().err
    assert not (tmp_path / "x.md").exists()
    monkeypatch.chdir(tiny.root)
    monkeypatch.setattr(proof_report, "SRC_PREFIX", f"src/{_PKG}")
    argv = ["run", "--modules", "calc.py", "--tiers", "unit", "--test-map", "map.json", "--allow-no-model"]
    assert proof_report.main([*argv, "--out", str(foreign), "--resume"]) != 0
    assert "'status'" in capsys.readouterr().err


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_run_refuses_to_start_without_the_bundled_models_unless_allowed(
    tiny: _Run, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tiny.root)
    monkeypatch.setattr(proof_report, "SRC_PREFIX", f"src/{_PKG}")
    argv = ["run", "--modules", "calc.py", "--tiers", "unit", "--test-map", "map.json", "--out", "never.json"]
    assert proof_report.main(argv) != 0
    assert str(proof_report._MODEL_FILE) in capsys.readouterr().err
    assert not (tiny.root / "never.json").exists()


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_pytest_internal_error_exit_is_a_broken_run_not_a_kill(monkeypatch: pytest.MonkeyPatch) -> None:
    ran = subprocess.CompletedProcess([], 3, stdout="FAILED tests/unit/test_x.py::test_y - boom\n", stderr="")
    monkeypatch.setattr(proof_report, "run_test_command", lambda *a, **k: ran)
    result = proof_report.run_pytest(["tests/unit/test_x.py::test_y"], timeout=5, test_timeout=0)
    assert result["verdict"] == "error"
    assert result["failed"] == []


def _fingerprint_repo(root: Path) -> None:
    for rel, text in {
        "src/a.py": "A = 1\n",
        "tests/test_a.py": "def test_a():\n    pass\n",
        "framework/rules/r.yml": "id: r\n",
        "pyproject.toml": "[project]\nname = 'x'\n",
        "uv.lock": "v = 1\n",
    }.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "c")


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize(
    ("rel", "text"),
    [
        ("framework/rules/r.yml", "id: changed\n"),
        ("pyproject.toml", "[project]\nname = 'y'\n"),
        ("uv.lock", "v = 2\n"),
        ("tests/test_new_untracked.py", "def test_b():\n    pass\n"),
        ("src/new_untracked.py", "B = 2\n"),
    ],
)
def test_the_fingerprint_changes_with_every_input_a_cached_verdict_depends_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rel: str, text: str
) -> None:
    _fingerprint_repo(tmp_path)
    monkeypatch.chdir(tmp_path)
    before = proof_report.code_fingerprint()
    assert proof_report.code_fingerprint() == before
    (tmp_path / rel).write_text(text, encoding="utf-8")
    assert proof_report.code_fingerprint() != before
