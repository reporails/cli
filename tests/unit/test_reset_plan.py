"""Unit tests for scripts/reset_plan.py (the unit and integration reset: plan, apply, check).

Tiny synthetic reports, pytest maps and test files in a temp folder stand in for a proof run:

- every collected unit and integration test is deleted unless a keep reason holds: the cover of a
  mutant no behave top-up killed, the tests that ran on a mutant only a timeout caught, a structural
  floor, or a test of the maintainer scripts;
- a test is grouped under the module where it runs the most mapped lines, or under one pseudo-module;
- U' (killed by a unit or integration test, by no behave top-up scenario) and the greedy keep cover;
- apply removes a decorated function, an emptied class and an emptied file, and leaves the rest
  of each file byte-identical;
- check exits 1 naming a newly surviving key, 0 when none, 2 when the after report lacks a key;
- rates show a lost unit kill on the unit tier only while another tier still kills, and refuse after
  reports that lack a check module;
- attribution lists each kept function once with its reason and the kills an extra report records, and
  with top-up reports each U' key's behave verdict (pending when no report holds it).
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

pytestmark = [
    pytest.mark.unit,
    pytest.mark.subsys_gates,
    pytest.mark.module("scripts/reset_plan.py", "scripts/proof_report.py"),
]

_SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


proof_report = _load("proof_report")
reset_plan = _load("reset_plan")

_SRC = "src/reporails_cli"
_A, _B = "a.py", "b.py"
_T = "tests/unit/test_x.py"


def _mutant(
    module: str, line: int, unit: list[str], integration: list[str] | None = None, ran: list[str] | None = None
) -> dict[str, Any]:
    """A mutant record in the shape of a real report record: `tiers.<tier>.ran_ids` names the tests that ran."""
    ran_ids = sorted({*unit, *(ran or [])})
    tiers: dict[str, Any] = {}
    if ran_ids:
        verdict = "caught" if unit else "survived"
        tiers["unit"] = {"verdict": verdict, "capped": False, "ran": len(ran_ids), "ran_ids": ran_ids}
    if integration:
        tiers["integration"] = {"verdict": "caught", "capped": False, "ran": len(integration), "ran_ids": integration}
    return {
        "tiers": tiers,
        "module": module,
        "line": line,
        "col": 4,
        "operator": "swap",
        "replacement": f"r{line}",
        "verdict": "caught" if unit or integration else "survived",
        "killed_by": {"unit": unit, "integration": integration or []},
    }


def _report(modules: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    return {
        "modules": {
            m: {
                "status": "probed",
                "kill_rate": {"unit": {"killed": 1, "planted": 2}, "integration": {"killed": 0, "planted": 2}},
                "mutants": mutants,
            }
            for m, mutants in modules.items()
        },
        "tests": {},
    }


def _write(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _owners(cover: dict[str, dict[str, list[str]]]) -> dict[str, dict[str, int]]:
    """`{test id: {src path: run-line count}}`, the ownership sidecar a map build writes beside the map."""
    owners: dict[str, dict[str, int]] = {}
    for module, per_line in cover.items():
        for ids in per_line.values():
            for test_id in ids:
                counts = owners.setdefault(test_id, {})
                counts[f"{_SRC}/{module}"] = counts.get(f"{_SRC}/{module}", 0) + 1
    return owners


def _map_files(
    tmp_path: Path,
    cover: dict[str, dict[str, list[str]]],
    setup: dict[str, dict[str, list[str]]] | None = None,
    collected: list[str] | None = None,
) -> Path:
    """The folded test map (run and setup lines both), the run-only ownership sidecar and the collected ids.

    The collected ids are every id the map names plus `collected` (tests that reach no source line).
    """
    folded: dict[str, dict[str, list[str]]] = {}
    for part in (cover, setup or {}):
        for module, per_line in part.items():
            for line, ids in per_line.items():
                slot = folded.setdefault(f"{_SRC}/{module}", {}).setdefault(line, [])
                slot.extend(i for i in ids if i not in slot)
    _write(tmp_path / "map.owners.json", _owners(cover))
    named = {i for per_line in folded.values() for ids in per_line.values() for i in ids}
    _write(tmp_path / "map.tests.json", sorted(named | set(collected or [])))
    return _write(tmp_path / "map.json", folded)


def _plan_for(
    tmp_path: Path,
    mutants: dict[str, list[dict[str, Any]]],
    cover: dict[str, dict[str, list[str]]],
    setup: dict[str, dict[str, list[str]]] | None = None,
    collected: list[str] | None = None,
    topup: list[Path] | None = None,
) -> dict[str, Any]:
    report = _write(tmp_path / "ui.json", _report(mutants))
    test_map = _map_files(tmp_path, cover, setup, collected)
    out = tmp_path / "plan.json"
    argv = ["plan", "--ui", str(report), "--test-map", str(test_map), "--out", str(out), "--root", str(tmp_path)]
    if topup:
        argv += ["--topup", ",".join(map(str, topup))]
    assert reset_plan.main(argv) == 0
    return json.loads(out.read_text(encoding="utf-8"))


def _kept(plan: dict[str, Any], module: str) -> list[str]:
    return [k["function"] for k in plan["modules"][module]["keep"]]


def _reasons(plan: dict[str, Any]) -> dict[str, str]:
    """`{kept function: reason}` over every module group of the plan."""
    return {k["function"]: k["reason"] for m in plan["modules"].values() for k in m["keep"]}


def test_the_only_killer_is_kept(tmp_path: Path) -> None:
    only, dup1, dup2 = f"{_T}::test_only", f"{_T}::test_dup1", f"{_T}::test_dup2"
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [only]), _mutant(_A, 2, [dup1, dup2], ["tests/integration/test_i.py::test_i"])]},
        {_A: {"1": [only], "2": [dup1, dup2]}},
    )
    module = plan["modules"][_A]
    assert _kept(plan, _A) == [only]
    assert module["delete"] == [dup1, dup2]
    assert module["keep"][0]["u_prime"] == [reset_plan.mutant_key(_mutant(_A, 1, [only]))]


def test_owner_is_the_module_with_most_mapped_lines(tmp_path: Path) -> None:
    shared, other = f"{_T}::test_shared", f"{_T}::test_other"
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [], ran=[other])], _B: [_mutant(_B, 1, [], ran=[shared])]},
        {_A: {"1": [shared, other]}, _B: {"1": [shared], "2": [shared], "3": [shared]}},
    )
    assert plan["modules"][_B]["delete"] == [shared]
    assert plan["modules"][_A]["delete"] == [other]


def test_greedy_cover_prefers_the_test_killing_most(tmp_path: Path) -> None:
    big, small = f"{_T}::test_big", f"{_T}::test_small"
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [big, small]), _mutant(_A, 2, [big])]},
        {_A: {"1": [big, small], "2": [big]}},
    )
    assert _kept(plan, _A) == [big]
    assert plan["modules"][_A]["delete"] == [small]


def test_a_test_that_ran_and_killed_nothing_is_deleted(tmp_path: Path) -> None:
    killer, unproven = f"{_T}::test_killer", f"{_T}::test_unproven"
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [killer]), _mutant(_A, 2, [], ran=[unproven])]},
        {_A: {"1": [killer], "2": [unproven]}},
    )
    assert plan["modules"][_A]["delete"] == [unproven]
    assert _kept(plan, _A) == [killer]


def test_a_parametrized_function_is_kept_when_one_row_kills(tmp_path: Path) -> None:
    rows = [f"{_T}::test_param[x]", f"{_T}::test_param[y]"]
    plan = _plan_for(tmp_path, {_A: [_mutant(_A, 1, [rows[1]])]}, {_A: {"1": rows}})
    assert _kept(plan, _A) == [f"{_T}::test_param"]
    assert plan["modules"][_A]["delete"] == []


def test_an_integration_test_is_owned_and_deleted_like_a_unit_test(tmp_path: Path) -> None:
    integration = "tests/integration/test_i.py::test_i"
    plan = _plan_for(
        tmp_path, {_A: [_mutant(_A, 1, [], ran=[f"{_T}::test_u"])]}, {_A: {"1": [integration, f"{_T}::test_u"]}}
    )
    assert plan["modules"][_A]["delete"] == [integration, f"{_T}::test_u"]


def test_an_integration_test_that_is_a_mutants_only_killer_is_kept_as_cover(tmp_path: Path) -> None:
    integration, idle = "tests/integration/test_i.py::test_i", f"{_T}::test_idle"
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [], integration=[integration], ran=[idle])]},
        {_A: {"1": [integration, idle]}},
    )
    assert _reasons(plan) == {integration: "cover"}
    assert plan["modules"][_A]["delete"] == [idle]


def test_a_mutant_behave_top_up_killed_keeps_no_unit_or_integration_killer(tmp_path: Path) -> None:
    unit, integration = f"{_T}::test_u", "tests/integration/test_i.py::test_i"
    record = _mutant(_A, 1, [unit], integration=[integration])
    behave = {**_mutant(_A, 1, []), "killed_by": {"behave": ["tests/behave/x.feature:3"]}}
    behave["tiers"] = {"behave": {"verdict": "caught", "capped": False, "ran": 1}}
    topup = _write(tmp_path / "bh.json", _report({_A: [behave]}))
    plan = _plan_for(tmp_path, {_A: [record]}, {_A: {"1": [unit, integration]}}, topup=[topup])
    assert plan["modules"][_A]["u_prime"] == []
    assert _reasons(plan) == {}
    assert plan["modules"][_A]["delete"] == [integration, unit]


def test_a_floor_file_and_a_scripts_test_are_kept_with_their_reasons(tmp_path: Path) -> None:
    floor, tool = "tests/unit/test_import_boundary.py::test_layers", "tests/unit/test_tool.py::test_tool"
    nested_floor = "tests/unit/architecture/test_rules.py::test_rule"
    plain = f"{_T}::test_plain"
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "my_tool.py").write_text("X = 1\n", encoding="utf-8")
    (tmp_path / "tests/unit").mkdir(parents=True)
    source = (
        "import sys\nfrom pathlib import Path\n\n"
        'sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))\n'
        "import my_tool\n\n\ndef test_tool() -> None:\n    assert my_tool.X\n"
    )
    (tmp_path / "tests/unit/test_tool.py").write_text(source, encoding="utf-8")
    (tmp_path / _T).write_text('"""Doc."""\n\n\ndef test_plain() -> None:\n    assert True\n', encoding="utf-8")
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [], ran=[floor, tool, plain])]},
        {_A: {"1": [floor, tool, plain]}},
        collected=[nested_floor],
    )
    assert _reasons(plan) == {floor: "floor", nested_floor: "floor", tool: "tooling"}
    assert plan["modules"][_A]["delete"] == [plain]


def test_the_guard_that_a_hook_run_leaves_the_host_repo_alone_is_kept_as_a_floor(tmp_path: Path) -> None:
    guard = (
        "tests/integration/test_suite_leaves_host_repo_alone.py"
        "::test_behave_run_under_hook_git_dir_leaves_host_config_unchanged"
    )
    unproven = "tests/integration/test_other.py::test_other"
    plan = _plan_for(tmp_path, {_A: [_mutant(_A, 1, [], ran=[f"{_T}::test_plain"])]}, {}, collected=[guard, unproven])
    assert _reasons(plan) == {guard: "floor"}
    assert plan["modules"][reset_plan.UNOWNED]["delete"] == [unproven]


def test_a_scripts_test_is_recognised_by_a_path_load_of_the_scripts_folder() -> None:
    source = (
        "import importlib.util\nfrom pathlib import Path\n\n"
        '_SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"\n'
        'spec = importlib.util.spec_from_file_location("x", _SCRIPTS / "x.py")\n'
    )
    assert reset_plan.is_tooling_source(source, set()) is True
    assert reset_plan.is_tooling_source("import json\n", {"json.py"}) is True
    assert reset_plan.is_tooling_source("import json\n", {"my_tool.py"}) is False


@pytest.mark.parametrize(
    "source",
    [
        'from pathlib import Path\n\nREPO = Path(__file__).parents[2]\nGATE = REPO / "scripts" / "x.sh"\n',
        'import subprocess\n\nsubprocess.run(["bash", "scripts/x.sh"], check=False)\n',
        'from pathlib import Path\n\nGATE = Path("r") / "scripts/x.sh"\n',
    ],
)
def test_a_test_that_runs_a_repo_script_by_path_is_tooling(source: str) -> None:
    assert reset_plan.is_tooling_source(source, {"x.sh"}) is True


@pytest.mark.parametrize(
    "source",
    [
        '"""Verified with scripts/x.sh before the fix."""\n',
        'TEXT = "Run the hook scripts first."\n',
        'from pathlib import Path\n\n(Path("tmp") / "scripts" / "fixture.sh").write_text("")\n',
        'COMMAND = "./scripts/other.sh"\n',
    ],
)
def test_a_test_that_only_mentions_scripts_is_not_tooling(source: str) -> None:
    assert reset_plan.is_tooling_source(source, {"x.sh"}) is False


def test_an_unowned_test_is_deleted_and_grouped_under_the_pseudo_module(tmp_path: Path) -> None:
    unowned = "tests/unit/test_no_lines.py::test_reaches_nothing"
    target = tmp_path / "tests/unit/test_no_lines.py"
    target.parent.mkdir(parents=True)
    target.write_text('"""Doc."""\n\n\ndef test_reaches_nothing() -> None:\n    assert True\n', encoding="utf-8")
    plan = _plan_for(tmp_path, {_A: [_mutant(_A, 1, [])]}, {}, collected=[unowned])
    group = reset_plan.UNOWNED
    assert plan["modules"][group]["delete"] == [unowned]
    assert plan["owners"][unowned] == group
    plan_path = _write(tmp_path / "plan.json", plan)
    args = ["apply", "--plan", str(plan_path), "--module", group, "--root", str(tmp_path), "--no-fix-imports"]
    assert reset_plan.main(args) == 0
    assert not target.exists()


_SOURCE = '''"""Doc."""

import os

import pytest


def test_keep() -> None:
    assert os.sep


@pytest.mark.parametrize("x", [1, 2])
def test_drop(x: int) -> None:
    assert x


class TestAll:
    def test_one(self) -> None:
        assert True

    def test_two(self) -> None:
        assert True


class TestPart:
    def test_gone(self) -> None:
        assert True

    def test_stay(self) -> None:
        assert True


def test_last() -> None:
    assert True
'''

_KEPT_SOURCE = '''"""Doc."""

import os

import pytest


def test_keep() -> None:
    assert os.sep


class TestPart:
    def test_stay(self) -> None:
        assert True
'''


def _applied_plan(tmp_path: Path, deletes: list[str]) -> Path:
    plan = {
        "modules": {
            _A: {
                "delete": deletes,
                "delete_ids": deletes,
                "keep": [
                    {"function": f"{_T}::test_keep", "ids": [f"{_T}::test_keep"], "reason": "cover", "u_prime": ["k1"]}
                ],
                "killed_before": ["k1", "k2"],
            }
        }
    }
    return _write(tmp_path / "plan.json", plan)


def test_apply_removes_functions_classes_and_leaves_the_rest_byte_identical(tmp_path: Path) -> None:
    target = tmp_path / _T
    target.parent.mkdir(parents=True)
    target.write_text(_SOURCE, encoding="utf-8")
    deletes = [f"{_T}::{n}" for n in ("test_drop", "TestAll::test_one", "TestAll::test_two", "TestPart::test_gone")]
    deletes.append(f"{_T}::test_last")
    plan = _applied_plan(tmp_path, deletes)
    args = ["apply", "--plan", str(plan), "--module", _A, "--root", str(tmp_path), "--no-fix-imports"]
    assert reset_plan.main(args) == 0
    assert target.read_text(encoding="utf-8") == _KEPT_SOURCE
    record = json.loads((tmp_path / "tests/proof/reset/a.json").read_text(encoding="utf-8"))
    assert record["module"] == _A
    assert record["deleted"] == deletes
    assert record["kept"] == [{"function": f"{_T}::test_keep", "reason": "cover", "u_prime": ["k1"]}]
    assert record["killed_before"] == ["k1", "k2"]
    assert reset_plan.main(args) == 0
    assert target.read_text(encoding="utf-8") == _KEPT_SOURCE


def test_apply_deletes_an_emptied_file(tmp_path: Path) -> None:
    target = tmp_path / "tests/unit/test_gone.py"
    target.parent.mkdir(parents=True)
    target.write_text('"""Doc."""\n\nimport os\n\n\ndef test_a() -> None:\n    assert os.sep\n', encoding="utf-8")
    plan = _applied_plan(tmp_path, ["tests/unit/test_gone.py::test_a"])
    args = ["apply", "--plan", str(plan), "--module", _A, "--root", str(tmp_path), "--no-fix-imports"]
    assert reset_plan.main(args) == 0
    assert not target.exists()


def _after(tmp_path: Path, killed: set[int], absent: bool = False) -> Path:
    mutants = [_mutant(_A, n, [f"{_T}::t"] if n in killed else []) for n in (1, 2)]
    return _write(tmp_path / "after.json", _report({} if absent else {_A: mutants}))


def _check_plan(tmp_path: Path) -> Path:
    keys = [reset_plan.key_dict(_mutant(_A, n, [])) for n in (1, 2)]
    plan = {"modules": {_A: {"delete": [], "delete_ids": [], "keep": [], "killed_before": keys}}}
    return _write(tmp_path / "plan.json", plan)


def test_check_names_a_newly_surviving_key(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    args = ["check", "--plan", str(_check_plan(tmp_path)), "--module", _A, "--after", str(_after(tmp_path, {1}))]
    assert reset_plan.main(args) == 1
    result = json.loads(capsys.readouterr().out)
    assert result == {"module": _A, "newly_surviving": [reset_plan.mutant_key(_mutant(_A, 2, []))]}


def test_check_passes_when_every_key_is_still_killed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    args = ["check", "--plan", str(_check_plan(tmp_path)), "--module", _A, "--after", str(_after(tmp_path, {1, 2}))]
    assert reset_plan.main(args) == 0
    assert json.loads(capsys.readouterr().out) == {"module": _A, "newly_surviving": []}


def test_check_refuses_an_after_report_without_the_module(tmp_path: Path) -> None:
    after = _after(tmp_path, set(), absent=True)
    args = ["check", "--plan", str(_check_plan(tmp_path)), "--module", _A, "--after", str(after)]
    assert reset_plan.main(args) == 2


def test_check_refuses_an_after_report_missing_a_mutant(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    after = _write(tmp_path / "after.json", _report({_A: [_mutant(_A, 1, [f"{_T}::t"])]}))
    args = ["check", "--plan", str(_check_plan(tmp_path)), "--module", _A, "--after", str(after)]
    assert reset_plan.main(args) == 2
    assert reset_plan.mutant_key(_mutant(_A, 2, [])) in capsys.readouterr().err


def test_mutant_key_prefers_the_recorded_key() -> None:
    record = _mutant(_A, 3, [])
    recorded = {"line": 9, "col": 1, "operator": "swap", "replacement": "z"}
    assert reset_plan.mutant_key({**record, "key": recorded}) == reset_plan.canon_key(_A, recorded)
    assert reset_plan.mutant_key(record) != reset_plan.mutant_key({**record, "key": recorded})


def test_plan_writes_killed_before_as_raw_key_dicts(tmp_path: Path) -> None:
    recorded = {"line": 5, "col": 2, "operator": "swap", "replacement": "q"}
    plan = _plan_for(tmp_path, {_A: [{**_mutant(_A, 5, [f"{_T}::t"]), "key": recorded}]}, {_A: {"5": [f"{_T}::t"]}})
    assert plan["modules"][_A]["killed_before"] == [recorded]


# --- a mutant killed by a whole-run timeout ----------------------------------------------------


def _hung(module: str, line: int, ran: list[str], tier: str = "unit") -> dict[str, Any]:
    """A mutant whose `tier` run timed out: killed, but by no test named, with the ids that ran recorded."""
    record = _mutant(module, line, [])
    record["verdict"] = "hang"
    record["tiers"] = {tier: {"verdict": "hang", "ran": len(ran), "ran_ids": ran}}
    return record


def test_a_hang_killed_mutant_keeps_the_tests_that_ran_on_it(tmp_path: Path) -> None:
    hung_test, idle = f"{_T}::test_hung", f"{_T}::test_idle"
    plan = _plan_for(
        tmp_path,
        {_A: [_hung(_A, 1, [hung_test]), _mutant(_A, 2, [], ran=[idle])]},
        {_A: {"1": [hung_test, idle]}},
    )
    module = plan["modules"][_A]
    assert _reasons(plan) == {hung_test: "hung"}
    assert module["delete"] == [idle]
    assert module["killed_before"] == [reset_plan.key_dict(_hung(_A, 1, [hung_test]))]


def test_a_hang_killed_mutant_also_killed_by_name_keeps_the_named_cover_and_deletes_the_hung_test(
    tmp_path: Path,
) -> None:
    hung_test, namer = f"{_T}::test_hung", f"{_T}::test_namer"
    named = _write(tmp_path / "named.json", _report({_A: [_mutant(_A, 1, [namer])]}))
    hung = _write(tmp_path / "hung.json", _report({_A: [_hung(_A, 1, [hung_test])]}))
    test_map = _map_files(tmp_path, {_A: {"1": [hung_test, namer]}})
    out = tmp_path / "plan.json"
    argv = ["plan", "--ui", f"{named},{hung}", "--test-map", str(test_map), "--out", str(out), "--root", str(tmp_path)]
    assert reset_plan.main(argv) == 0
    plan = json.loads(out.read_text(encoding="utf-8"))
    assert _reasons(plan) == {namer: "cover"}
    assert plan["modules"][_A]["delete"] == [hung_test]


def test_a_hang_in_the_integration_tier_keeps_the_integration_tests_that_ran(tmp_path: Path) -> None:
    unit_test, integration = f"{_T}::test_u", "tests/integration/test_i.py::test_i"
    record = _hung(_A, 1, [integration], tier="integration")
    record["tiers"]["unit"] = {"verdict": "survived", "ran": 1, "ran_ids": [unit_test]}
    plan = _plan_for(tmp_path, {_A: [record]}, {_A: {"1": [unit_test, integration]}})
    assert _reasons(plan) == {integration: "hung"}
    assert plan["modules"][_A]["delete"] == [unit_test]
    assert len(plan["modules"][_A]["killed_before"]) == 1


def test_plan_refuses_a_unit_hang_without_the_ids_that_ran(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    record = _hung(_A, 1, [])
    del record["tiers"]["unit"]["ran_ids"]
    report = _write(tmp_path / "ui.json", _report({_A: [record]}))
    test_map = _map_files(tmp_path, {_A: {"1": [f"{_T}::test_u"]}})
    out = tmp_path / "plan.json"
    argv = ["plan", "--ui", str(report), "--test-map", str(test_map), "--out", str(out), "--root", str(tmp_path)]
    assert reset_plan.main(argv) == 2
    assert not out.exists()
    assert reset_plan.mutant_key(record) in capsys.readouterr().err


def test_check_counts_a_hang_as_killed_and_fails_when_the_hung_mutant_survives(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    hung_test = f"{_T}::test_hung"
    before = _plan_for(tmp_path, {_A: [_hung(_A, 1, [hung_test])]}, {_A: {"1": [hung_test]}})
    plan = _write(tmp_path / "plan.json", before)
    still = _write(tmp_path / "still.json", _report({_A: [_hung(_A, 1, [hung_test])]}))
    assert reset_plan.main(["check", "--plan", str(plan), "--module", _A, "--after", str(still)]) == 0
    capsys.readouterr()
    gone = _write(tmp_path / "gone.json", _report({_A: [_mutant(_A, 1, [])]}))
    assert reset_plan.main(["check", "--plan", str(plan), "--module", _A, "--after", str(gone)]) == 1
    assert json.loads(capsys.readouterr().out)["newly_surviving"] == [reset_plan.mutant_key(_mutant(_A, 1, []))]


# --- capped survivors --------------------------------------------------------------------------


def test_plan_reports_the_capped_survivors_per_module_and_in_total(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    capped = {**_mutant(_A, 1, []), "capped": True}
    killed_capped = {**_mutant(_A, 2, [f"{_T}::t"]), "capped": True}
    plan = _plan_for(tmp_path, {_A: [capped, killed_capped, _mutant(_A, 3, [])]}, {_A: {"1": [f"{_T}::t"]}})
    assert plan["modules"][_A]["capped_survivors"] == {"count": 1, "keys": [reset_plan.key_dict(capped)]}
    assert "1 capped survivors" in capsys.readouterr().out


# --- which tests the reset may delete ------------------------------------------------------------

_C = "c.py"


def test_setup_lines_do_not_decide_the_owner(tmp_path: Path) -> None:
    only_run = f"{_T}::test_run_hits_b"
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [], ran=[only_run])], _B: [_mutant(_B, 1, [], ran=[only_run])]},
        {_B: {"1": [only_run]}},
        setup={_A: {"1": [only_run], "2": [only_run], "3": [only_run]}},
    )
    assert plan["modules"][_B]["delete"] == [only_run]
    assert plan["modules"][_A]["delete"] == []


def test_an_owned_test_no_mutant_ran_is_deleted(tmp_path: Path) -> None:
    ran, capped = f"{_T}::test_ran", f"{_T}::test_capped_out"
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [], ran=[ran]), _mutant(_A, 2, [])]},
        {_A: {"1": [ran, capped], "2": [capped]}},
    )
    assert plan["modules"][_A]["delete"] == [capped, ran]
    assert _kept(plan, _A) == []


def test_a_test_owned_by_an_unprobed_module_is_deleted_under_its_owner(tmp_path: Path) -> None:
    visitor = f"{_T}::test_owned_by_c"
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [], ran=[visitor])]},
        {_A: {"1": [visitor]}, _C: {"1": [visitor], "2": [visitor]}},
    )
    assert plan["modules"][_A]["delete"] == []
    assert plan["modules"][_C]["delete"] == [visitor]
    assert plan["modules"][_C]["killed_before"] == []


def test_a_kill_a_kept_test_also_makes_deletes_the_test_and_a_unique_kill_keeps_it(tmp_path: Path) -> None:
    unique, shared, twin = f"{_T}::test_unique", f"{_T}::test_shared", f"{_T}::test_twin"
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [unique]), _mutant(_A, 2, [shared, twin])]},
        {_A: {"1": [unique], "2": [shared, twin]}},
    )
    assert unique in _kept(plan, _A)
    assert len(_kept(plan, _A)) == 2
    assert len(plan["modules"][_A]["delete"]) == 1


def test_check_lists_a_module_outside_the_owners_when_a_deleted_test_killed_there(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    deleted, keeper = f"{_T}::test_deleted", f"{_T}::test_keeper"
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [], ran=[deleted])], _B: [_mutant(_B, 1, [deleted, keeper])]},
        {_A: {"1": [deleted]}, _B: {"1": [keeper]}},
    )
    assert plan["modules"][_A]["delete"] == [deleted]
    assert plan["modules"][_B]["delete"] == []
    assert plan["check_modules"] == [_B]
    plan_path = _write(tmp_path / "plan.json", plan)
    after = _write(tmp_path / "after.json", _report({_B: [_mutant(_B, 1, [keeper])]}))
    capsys.readouterr()
    assert reset_plan.main(["check", "--plan", str(plan_path), "--after", str(after)]) == 0
    assert json.loads(capsys.readouterr().out) == {"module": _B, "newly_surviving": []}
    gone = _write(tmp_path / "gone.json", _report({_B: [_mutant(_B, 1, [])]}))
    assert reset_plan.main(["check", "--plan", str(plan_path), "--after", str(gone)]) == 1


_HELPER_ONLY = '''"""Doc."""

import pytest


def _helper() -> int:
    return 1


@pytest.fixture
def shared() -> int:
    return _helper()


def test_a(shared: int) -> None:
    assert shared
'''


def test_apply_deletes_a_file_left_with_only_helpers_and_fixtures(tmp_path: Path) -> None:
    target = tmp_path / "tests/unit/test_helpers.py"
    target.parent.mkdir(parents=True)
    target.write_text(_HELPER_ONLY, encoding="utf-8")
    plan = _applied_plan(tmp_path, ["tests/unit/test_helpers.py::test_a"])
    args = ["apply", "--plan", str(plan), "--module", _A, "--root", str(tmp_path), "--no-fix-imports"]
    assert reset_plan.main(args) == 0
    assert not target.exists()


_READER = '''"""Doc."""

from {source} import _helper


def test_b() -> None:
    assert _helper() == 1
'''


def _test_names(source: str) -> list[str]:
    nodes = ast.walk(ast.parse(source))
    return [n.name for n in nodes if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]


@pytest.mark.parametrize(
    ("reader", "source"),
    [
        ("tests/unit/test_reader.py", "tests.unit.test_helpers"),
        ("tests/unit/test_reader.py", ".test_helpers"),
        ("tests/unit/deeper/test_reader.py", "..test_helpers"),
    ],
)
def test_apply_keeps_an_emptied_file_a_kept_test_imports_as_its_helper_module(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], reader: str, source: str
) -> None:
    target = tmp_path / "tests/unit/test_helpers.py"
    target.parent.mkdir(parents=True)
    target.write_text(_HELPER_ONLY, encoding="utf-8")
    importer = tmp_path / reader
    importer.parent.mkdir(parents=True, exist_ok=True)
    importer.write_text(_READER.format(source=source), encoding="utf-8")
    for package in ("tests", "tests/unit", "tests/unit/deeper"):
        (tmp_path / package).mkdir(exist_ok=True)
        (tmp_path / package / "__init__.py").write_text("", encoding="utf-8")
    plan = _applied_plan(tmp_path, ["tests/unit/test_helpers.py::test_a"])
    args = ["apply", "--plan", str(plan), "--module", _A, "--root", str(tmp_path), "--no-fix-imports"]
    assert reset_plan.main(args) == 0
    assert _test_names(target.read_text(encoding="utf-8")) == []
    module = reader.removesuffix(".py").replace("/", ".")
    run = subprocess.run(
        [sys.executable, "-c", f"import {module} as m; m.test_b()"],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    assert f"helper module tests/unit/test_helpers.py (imported by {reader})" in capsys.readouterr().out


def test_apply_deletes_an_emptied_file_only_a_like_named_module_is_imported_from(tmp_path: Path) -> None:
    target = tmp_path / "tests/unit/test_helpers.py"
    target.parent.mkdir(parents=True)
    target.write_text(_HELPER_ONLY, encoding="utf-8")
    neighbour = tmp_path / "tests/unit/test_reader.py"
    neighbour.write_text(_READER.format(source="tests.unit.test_helpers_two"), encoding="utf-8")
    plan = _applied_plan(tmp_path, ["tests/unit/test_helpers.py::test_a"])
    args = ["apply", "--plan", str(plan), "--module", _A, "--root", str(tmp_path), "--no-fix-imports"]
    assert reset_plan.main(args) == 0
    assert not target.exists()


_HELPER_CLASSES = '''"""Doc."""


class TestEmptied:
    VALUE = 1

    def _helper(self) -> int:
        return self.VALUE

    def test_a(self) -> None:
        assert self._helper()


class TestKept:
    def _helper(self) -> int:
        return 1

    def test_gone(self) -> None:
        assert self._helper()

    def test_stay(self) -> None:
        assert self._helper()


class TestUntargeted:
    def _helper(self) -> int:
        return 1


class TestOuter:
    def _helper(self) -> int:
        return 1

    class TestInner:
        def test_inner(self) -> None:
            assert True


class TestHost:
    def test_host(self) -> None:
        assert True

    class TestNested:
        def _helper(self) -> int:
            return 1

        def test_nested(self) -> None:
            assert self._helper()


def test_last() -> None:
    assert True
'''

_HELPER_CLASSES_KEPT = '''"""Doc."""


class TestKept:
    def _helper(self) -> int:
        return 1

    def test_stay(self) -> None:
        assert self._helper()


class TestUntargeted:
    def _helper(self) -> int:
        return 1


class TestHost:
    def test_host(self) -> None:
        assert True


def test_last() -> None:
    assert True
'''


def test_a_class_left_with_only_helpers_goes_whole_and_a_class_keeping_a_test_stays() -> None:
    targets = {
        ("TestEmptied", "test_a"),
        ("TestKept", "test_gone"),
        ("TestOuter", "TestInner", "test_inner"),
        ("TestHost", "TestNested", "test_nested"),
    }
    text, removed = reset_plan.remove_functions(_HELPER_CLASSES, targets)
    assert text == _HELPER_CLASSES_KEPT
    assert removed == 4


def test_apply_deletes_a_file_whose_test_class_keeps_only_helpers(tmp_path: Path) -> None:
    target = tmp_path / "tests/unit/test_class_helpers.py"
    target.parent.mkdir(parents=True)
    source = '"""Doc."""\n\n\nclass TestX:\n    def _helper(self) -> int:\n        return 1\n\n'
    target.write_text(source + "    def test_a(self) -> None:\n        assert self._helper()\n", encoding="utf-8")
    plan = _applied_plan(tmp_path, ["tests/unit/test_class_helpers.py::TestX::test_a"])
    args = ["apply", "--plan", str(plan), "--module", _A, "--root", str(tmp_path), "--no-fix-imports"]
    assert reset_plan.main(args) == 0
    assert not target.exists()


@pytest.mark.parametrize(
    ("source", "empty"),
    [
        ("class TestX:\n    def _helper(self) -> int:\n        return 1\n", True),
        ("class TestOuter:\n    class TestInner:\n        def test_x(self) -> None:\n            assert True\n", False),
    ],
)
def test_a_file_is_empty_only_when_no_function_or_nested_class_holds_a_test(source: str, empty: bool) -> None:
    assert reset_plan._is_empty_file(source) is empty


@pytest.mark.parametrize(
    ("verdict", "kept"),
    [("error", {}), ("hang", {"tests/unit/test_x.py::test_a": "hung", "tests/unit/test_x.py::test_b": "hung"})],
)
def test_an_error_or_hang_run_names_no_killer(tmp_path: Path, verdict: str, kept: dict[str, str]) -> None:
    handed = [f"{_T}::test_a", f"{_T}::test_b"]
    record = _mutant(_A, 1, [handed[0]], ran=handed)
    record["tiers"]["unit"]["verdict"] = verdict
    plan = _plan_for(tmp_path, {_A: [record]}, {_A: {"1": handed}})
    assert plan["modules"][_A]["u_prime"] == []
    assert _reasons(plan) == kept
    assert plan["modules"][_A]["delete"] == [f for f in handed if f not in kept]


def test_a_caught_run_names_its_killer(tmp_path: Path) -> None:
    handed = [f"{_T}::test_a", f"{_T}::test_b"]
    plan = _plan_for(tmp_path, {_A: [_mutant(_A, 1, [handed[0]], ran=handed)]}, {_A: {"1": handed}})
    assert _reasons(plan) == {handed[0]: "cover"}
    assert plan["modules"][_A]["delete"] == [handed[1]]


def test_plan_accepts_a_run_that_records_no_ids(tmp_path: Path) -> None:
    record = _mutant(_A, 1, [])
    record["tiers"] = {"unit": {"verdict": "survived", "capped": False, "ran": 2}}
    plan = _plan_for(tmp_path, {_A: [record]}, {_A: {"1": [f"{_T}::t"]}})
    assert plan["modules"][_A]["delete"] == [f"{_T}::t"]


_HELPERS = '"""Doc."""\n\n\ndef _helper() -> int:\n    return 1\n'
_HELPERS_FROM = '"""Doc."""\n\nfrom {source} import _helper\n\n\ndef _wrap() -> int:\n    return _helper()\n'
_TEST_FROM = '"""Doc."""\n\nfrom {source} import _helper\n\n\ndef test_b() -> None:\n    assert _helper() == 1\n'


def _tree(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")


def _left(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*.py"))


def test_prune_deletes_a_helpers_only_file_whose_importer_is_gone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _tree(tmp_path, {"tests/unit/test_helpers.py": _HELPERS, "tests/unit/test_other.py": _TEST_FROM.format(source="x")})
    assert reset_plan.main(["prune", "--root", str(tmp_path)]) == 0
    assert _left(tmp_path) == ["tests/unit/test_other.py"]
    assert "round 1: deleted tests/unit/test_helpers.py" in capsys.readouterr().out


def test_prune_deletes_a_helper_chain_nothing_imports_across_two_rounds(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = {"tests/unit/test_a.py": _HELPERS, "tests/unit/test_b.py": _HELPERS_FROM.format(source="tests.unit.test_a")}
    _tree(tmp_path, files)
    assert reset_plan.main(["prune", "--root", str(tmp_path)]) == 0
    assert _left(tmp_path) == []
    out = capsys.readouterr().out
    assert "round 1: deleted tests/unit/test_b.py" in out
    assert "round 2: deleted tests/unit/test_a.py" in out


@pytest.mark.parametrize(
    "files",
    [
        {
            "tests/unit/test_a.py": _HELPERS,
            "tests/unit/test_kept.py": _TEST_FROM.format(source="tests.unit.test_a"),
        },
        {
            "tests/unit/test_a.py": _HELPERS,
            "tests/unit/test_b.py": _HELPERS_FROM.format(source=".test_a"),
            "tests/unit/test_kept.py": _TEST_FROM.format(source="tests.unit.test_b"),
        },
    ],
    ids=["imported-by-a-kept-test", "chain-to-a-kept-test"],
)
def test_prune_keeps_a_helpers_only_file_a_kept_test_imports(tmp_path: Path, files: dict[str, str]) -> None:
    _tree(tmp_path, files)
    assert reset_plan.main(["prune", "--root", str(tmp_path)]) == 0
    assert _left(tmp_path) == sorted(files)


@pytest.mark.parametrize(
    ("rel", "text"),
    [
        ("tests/unit/test_x.py", '"""Doc."""\n\n\ndef test_x() -> None:\n    assert True\n'),
        ("tests/unit/test_cls.py", "class TestX:\n    def test_x(self) -> None:\n        assert True\n"),
        ("tests/unit/conftest.py", _HELPERS),
        ("tests/unit/__init__.py", _HELPERS),
        ("tests/unit/helpers.py", _HELPERS),
    ],
    ids=["test-function", "test-class", "conftest", "package-init", "not-a-test-file"],
)
def test_prune_never_deletes_a_file_holding_a_test_a_conftest_or_a_package_file(
    tmp_path: Path, rel: str, text: str
) -> None:
    _tree(tmp_path, {rel: text})
    assert reset_plan.main(["prune", "--root", str(tmp_path)]) == 0
    assert _left(tmp_path) == [rel]


def test_check_accepts_a_behave_top_up_report_as_after_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    after = _after(tmp_path, {1})
    behave = {**_mutant(_A, 2, []), "killed_by": {"behave": ["tests/behave/x.feature:3"]}}
    behave["tiers"] = {"behave": {"verdict": "caught", "capped": False, "ran": 1}}
    topup = _write(tmp_path / "bh.json", _report({_A: [behave]}))
    args = ["check", "--plan", str(_check_plan(tmp_path)), "--module", _A, "--after", f"{after},{topup}"]
    assert reset_plan.main(args) == 0
    assert json.loads(capsys.readouterr().out) == {"module": _A, "newly_surviving": []}


# --- per-module kill rates before and after the cut ----------------------------------------------


def _rated(modules: dict[str, list[dict[str, Any]]], sampled: int | None = None) -> dict[str, Any]:
    """A report whose every module carries the `kill_rate` the proof report computes from its mutants, and
    `sampled` (its mutant count unless given)."""
    report = _report(modules)
    for entry in report["modules"].values():
        entry["kill_rate"] = proof_report.kill_rates(entry["mutants"], proof_report.TIERS)
        entry["sampled"] = len(entry["mutants"]) if sampled is None else sampled
    return report


def _rates_row(text: str, module: str) -> list[str]:
    row = next(line for line in text.splitlines() if line.startswith(f"| {module} |"))
    return [cell.strip() for cell in row.strip("|").split("|")]


def test_rates_drop_a_lost_unit_kill_and_keep_any_when_integration_still_kills(tmp_path: Path) -> None:
    unit, integration = f"{_T}::test_u", "tests/integration/test_i.py::test_i"
    before_mutants = [_mutant(m, 1, [unit], [integration]) for m in (_A, _B)]
    before = _write(tmp_path / "before.json", _rated({m["module"]: [m] for m in before_mutants}))
    after = _write(tmp_path / "after.json", _report({_A: [_mutant(_A, 1, [], [integration])], _B: [before_mutants[1]]}))
    plan = _write(tmp_path / "plan.json", {"modules": {}, "check_modules": [_B, _A]})
    out = tmp_path / "rates.md"
    args = ["rates", "--plan", str(plan), "--before", str(before), "--after", str(after), "--out", str(out)]
    assert reset_plan.main(args) == 0
    text = out.read_text(encoding="utf-8")
    assert _rates_row(text, _A) == [_A, "1", "1/1", "0/1", "1/1", "1/1", "-", "1/1", "1/1"]
    assert _rates_row(text, _B) == [_B, "1", "1/1", "1/1", "1/1", "1/1", "-", "1/1", "1/1"]
    assert text.index(f"| {_A} |") < text.index(f"| {_B} |")


def test_rates_count_an_integration_kill_after_whose_before_run_broke(tmp_path: Path) -> None:
    unit, integration = f"{_T}::test_u", "tests/integration/test_i.py::test_i"
    record = _mutant(_A, 1, [unit], [integration])
    record["tiers"]["integration"]["verdict"] = "error"
    before = _write(tmp_path / "before.json", _rated({_A: [record]}))
    after = _write(tmp_path / "after.json", _report({_A: [_mutant(_A, 1, [], [integration])]}))
    plan = _write(tmp_path / "plan.json", {"modules": {}, "check_modules": [_A]})
    out = tmp_path / "rates.md"
    args = ["rates", "--plan", str(plan), "--before", str(before), "--after", str(after), "--out", str(out)]
    assert reset_plan.main(args) == 0
    row = _rates_row(out.read_text(encoding="utf-8"), _A)
    assert row == [_A, "1", "1/1", "0/1", "0/1", "1/1", "-", "1/1", "1/1"]


def test_rates_count_a_tier_kill_after_only_over_the_mutants_that_tier_planted_before(tmp_path: Path) -> None:
    unit, integration = f"{_T}::test_u", "tests/integration/test_i.py::test_i"
    before = _write(tmp_path / "before.json", _rated({_A: [_mutant(_A, 1, [unit]), _mutant(_A, 2, [], [integration])]}))
    after = _write(tmp_path / "after.json", _report({_A: [_mutant(_A, 1, [unit]), _mutant(_A, 2, [unit])]}))
    plan = _write(tmp_path / "plan.json", {"modules": {}, "check_modules": [_A]})
    out = tmp_path / "rates.md"
    args = ["rates", "--plan", str(plan), "--before", str(before), "--after", str(after), "--out", str(out)]
    assert reset_plan.main(args) == 0
    row = _rates_row(out.read_text(encoding="utf-8"), _A)
    assert row == [_A, "2", "1/1", "1/1", "1/1", "0/1", "-", "2/2", "2/2"]


def test_rates_any_after_drops_a_kill_lost_on_every_tier_and_keeps_a_behave_kill_before(tmp_path: Path) -> None:
    unit = f"{_T}::test_u"
    behave = {**_mutant(_A, 2, []), "verdict": "caught", "killed_by": {"behave": ["tests/behave/x.feature:3"]}}
    behave["tiers"] = {"behave": {"verdict": "caught", "capped": False, "ran": 1}}
    before = _write(tmp_path / "before.json", _rated({_A: [_mutant(_A, 1, [unit]), behave]}, sampled=5))
    after = _write(tmp_path / "after.json", _report({_A: [_mutant(_A, 1, [], ran=[unit]), _mutant(_A, 2, [])]}))
    plan = _write(tmp_path / "plan.json", {"modules": {}, "check_modules": [_A]})
    out = tmp_path / "rates.md"
    args = ["rates", "--plan", str(plan), "--before", str(before), "--after", str(after), "--out", str(out)]
    assert reset_plan.main(args) == 0
    row = _rates_row(out.read_text(encoding="utf-8"), _A)
    # sampled comes from the report (5, not its 2 mutants); any after is 1/2: the unit kill is lost on every
    # tier after while any before stays 2/2, and the behave kill before still counts
    assert row == [_A, "5", "1/1", "0/1", "-", "-", "1/1", "2/2", "1/2"]


def test_rates_refuse_after_reports_without_a_check_module(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    record = _mutant(_A, 1, [f"{_T}::test_u"])
    before = _write(tmp_path / "before.json", _rated({_A: [record], _B: [{**record, "module": _B}]}))
    after = _write(tmp_path / "after.json", _report({_A: [record]}))
    plan = _write(tmp_path / "plan.json", {"modules": {}, "check_modules": [_A, _B]})
    out = tmp_path / "rates.md"
    args = ["rates", "--plan", str(plan), "--before", str(before), "--after", str(after), "--out", str(out)]
    assert reset_plan.main(args) == 2
    assert _B in capsys.readouterr().err
    assert not out.exists()


# --- why each kept test stays --------------------------------------------------------------------


def test_attribution_lists_every_kept_function_once_with_its_reason_and_recorded_kills(tmp_path: Path) -> None:
    cover, floor = f"{_T}::test_cover", "tests/unit/test_import_boundary.py::test_layers"
    tool = "tests/unit/test_tool.py::test_tool"

    def keep(function: str, reason: str, u_prime: list[str], ids: list[str] | None = None) -> dict[str, Any]:
        return {"function": function, "ids": ids or [function], "reason": reason, "u_prime": u_prime, "hung": []}

    plan = {
        "modules": {
            _A: {"keep": [keep(cover, "cover", ["k1"], [f"{cover}[x]", f"{cover}[y]"]), keep(floor, "floor", [])]},
            _B: {"keep": [keep(tool, "tooling", ["k2"])]},
        },
        "check_modules": [],
    }
    kill = {"line": 3, "module": _A, "operator": "swap", "replacement": "r3"}
    extra = _report({})
    extra["tests"] = {f"{cover}[y]": {"tier": "unit", "kills": [kill]}, tool: {"tier": "unit", "kills": []}}
    out = tmp_path / "attribution.json"
    args = ["attribution", "--plan", str(_write(tmp_path / "plan.json", plan)), "--out", str(out)]
    assert reset_plan.main([*args, "--extra", str(_write(tmp_path / "extra.json", extra))]) == 0
    assert json.loads(out.read_text(encoding="utf-8")) == [
        {"function": floor, "module": _A, "reason": "floor", "u_prime": [], "kills": []},
        {"function": tool, "module": _B, "reason": "tooling", "u_prime": ["k2"], "kills": []},
        {"function": cover, "module": _A, "reason": "cover", "u_prime": ["k1"], "kills": [kill]},
    ]


def _behave(line: int, verdict: str, ran: int, covering: int) -> dict[str, Any]:
    """A behave top-up mutant record of module `_A`, trimmed from a real top-up record."""
    ran_ids = [f"tests/behave/x.feature:{n}" for n in range(ran)]
    killed = ran_ids[:1] if verdict == "caught" else []
    result = {"capped": ran < covering, "covering": covering, "ran": ran, "ran_ids": ran_ids, "verdict": verdict}
    return {
        "tiers": {"behave": result},
        "module": _A,
        "line": line,
        "col": 4,
        "operator": "swap",
        "replacement": f"r{line}",
        "verdict": verdict,
        "killed_by": {"behave": killed},
    }


def _attribution_args(tmp_path: Path) -> list[str]:
    """`attribution` over a plan whose cover entries hold U' keys 1 to 7 of `_A`, and three top-up reports.

    `t1.json` and `t2.json` (the default tree): key 1 caught (4 of 4); key 2 survived capped (6 of 22) in one
    and caught (3 of 22) in the other; key 4 uncovered; key 5 survived (6 of 6) in one and hung (2 of 6) in
    the other. `old.json` (another tree once `--report-tree` names it): key 3 survived (5 of 9), key 4 caught
    (3 of 3, outranking the default tree's run but not replacing it), key 6 caught. Key 7 is in no report.
    """
    key = {n: reset_plan.mutant_key(_behave(n, "caught", 1, 1)) for n in range(1, 8)}

    def cover(name: str, keys: list[int]) -> dict[str, Any]:
        function = f"{_T}::{name}"
        return {"function": function, "ids": [function], "reason": "cover", "u_prime": [key[n] for n in keys]}

    entries = [
        cover("test_a", [1, 2, 3]),
        cover("test_b", [3, 4]),
        cover("test_c", [1]),
        cover("test_d", [2]),
        cover("test_e", [5]),
        cover("test_f", [6]),
        cover("test_g", [7]),
    ]
    plan = _write(tmp_path / "plan.json", {"modules": {_A: {"keep": entries}}, "check_modules": []})
    first = [_behave(1, "caught", 4, 4), _behave(2, "survived", 6, 22), _behave(4, "uncovered", 0, 0)]
    second = [_behave(2, "caught", 3, 22), _behave(5, "hang", 2, 6)]
    old = [_behave(3, "survived", 5, 9), _behave(4, "caught", 3, 3), _behave(6, "caught", 1, 1)]
    paths = [
        _write(tmp_path / "t1.json", _report({_A: [*first, _behave(5, "survived", 6, 6)]})),
        _write(tmp_path / "t2.json", _report({_A: second})),
        _write(tmp_path / "old.json", _report({_A: old})),
    ]
    topup = ",".join(map(str, paths))
    return ["attribution", "--plan", str(plan), "--topup", topup, "--out", str(tmp_path / "attribution.json")]


def _short(rev: str) -> str:
    return subprocess.run(
        ["git", "rev-parse", "--short", rev], cwd=_SCRIPTS, capture_output=True, text=True, check=True
    ).stdout.strip()


def test_attribution_records_each_cover_keys_behave_verdict_head_first_then_an_older_tree_then_pending(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    head, older = _short("HEAD"), _short("HEAD^{tree}")
    override = f"{tmp_path / 'old.json'}=HEAD^{{tree}}"
    assert reset_plan.main([*_attribution_args(tmp_path), "--tree", "HEAD", "--report-tree", override]) == 0
    records = {r["function"]: r for r in json.loads((tmp_path / "attribution.json").read_text(encoding="utf-8"))}
    rows = [{k: v for k, v in row.items() if k != "key"} for row in records[f"{_T}::test_a"]["behave"]]
    assert [row["key"] for row in records[f"{_T}::test_a"]["behave"]] == records[f"{_T}::test_a"]["u_prime"]
    assert rows == [
        {"verdict": "caught", "ran": 4, "covering": 4, "tree": head},
        {"verdict": "caught", "ran": 3, "covering": 22, "tree": head},
        {"verdict": "survived", "ran": 5, "covering": 9, "tree": older},
    ]
    verdicts = {
        f.rsplit("::", 1)[1]: [(r["verdict"], r["ran"], r["tree"]) for r in rec["behave"]] for f, rec in records.items()
    }
    assert verdicts["test_b"] == [("survived", 5, older), ("uncovered", 0, head)]
    assert verdicts["test_e"] == [("hang", 2, head)]
    assert verdicts["test_f"] == [("caught", 1, older)]
    assert verdicts["test_g"] == [("pending", None, None)]
    out = capsys.readouterr().out
    assert (
        "cover behave: 2 with a recorded miss, 1 pending, 3 every key caught, 1 caught with a row on another tree"
    ) in out


def test_attribution_report_tree_names_a_topup_report_by_any_spelling_of_its_path(tmp_path: Path) -> None:
    override = f"{tmp_path}/./old.json=HEAD^{{tree}}"
    assert reset_plan.main([*_attribution_args(tmp_path), "--tree", "HEAD", "--report-tree", override]) == 0
    records = {r["function"]: r for r in json.loads((tmp_path / "attribution.json").read_text(encoding="utf-8"))}
    assert [row["tree"] for row in records[f"{_T}::test_f"]["behave"]] == [_short("HEAD^{tree}")]


@pytest.mark.parametrize(
    ("extra", "reason"),
    [
        ([], "--topup needs --tree"),
        (["--tree", "no-such-rev-0"], "cannot resolve --tree no-such-rev-0"),
        (["--tree", "HEAD", "--report-tree", "elsewhere.json=HEAD"], "--report-tree elsewhere.json is not a --topup"),
        (["--tree", "HEAD", "--report-tree", "{old}=no-such-rev-0"], "cannot resolve --report-tree no-such-rev-0"),
    ],
)
def test_attribution_refuses_a_topup_without_a_resolvable_tree(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: list[str], reason: str
) -> None:
    args = _attribution_args(tmp_path) + [a.format(old=tmp_path / "old.json") for a in extra]
    assert reset_plan.main(args) == 2
    assert f"ERROR: {reason}" in capsys.readouterr().err
    assert not (tmp_path / "attribution.json").exists()
