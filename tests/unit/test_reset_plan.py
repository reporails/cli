"""Unit tests for scripts/reset_plan.py (the unit-tier reset: plan, apply, check).

Tiny synthetic reports, pytest maps and test files in a temp folder stand in for a proof run:

- a unit test owned by the module where it runs the most mapped lines;
- U' (killed by a unit test, by no integration test) and the greedy keep cover: a test that is the
  only killer of a mutant is kept, a test whose kills a kept test also makes is deleted;
- unproven and not-reached tests are deleted;
- apply removes a decorated function, an emptied class and an emptied file, and leaves the rest
  of each file byte-identical;
- check exits 1 naming a newly surviving key, 0 when none, 2 when the after report lacks a key.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates]

_SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def _load(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


reset_plan = _load("reset_plan")

_SRC = "src/reporails_cli"
_A, _B = "a.py", "b.py"
_T = "tests/unit/test_x.py"


def _mutant(
    module: str, line: int, unit: list[str], integration: list[str] | None = None, ran: list[str] | None = None
) -> dict[str, Any]:
    """A mutant record in the shape of a real report record: `tiers.unit.ran_ids` names the unit tests that ran."""
    ran_ids = sorted({*unit, *(ran or [])})
    verdict = "caught" if unit else "survived"
    tiers = {"unit": {"verdict": verdict, "capped": False, "ran": len(ran_ids), "ran_ids": ran_ids}}
    return {
        "tiers": tiers if ran_ids else {},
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
    tmp_path: Path, cover: dict[str, dict[str, list[str]]], setup: dict[str, dict[str, list[str]]] | None = None
) -> Path:
    """The folded test map (run and setup lines both) and the run-only ownership sidecar beside it."""
    folded: dict[str, dict[str, list[str]]] = {}
    for part in (cover, setup or {}):
        for module, per_line in part.items():
            for line, ids in per_line.items():
                slot = folded.setdefault(f"{_SRC}/{module}", {}).setdefault(line, [])
                slot.extend(i for i in ids if i not in slot)
    _write(tmp_path / "map.owners.json", _owners(cover))
    return _write(tmp_path / "map.json", folded)


def _plan_for(
    tmp_path: Path,
    mutants: dict[str, list[dict[str, Any]]],
    cover: dict[str, dict[str, list[str]]],
    setup: dict[str, dict[str, list[str]]] | None = None,
) -> dict[str, Any]:
    report = _write(tmp_path / "ui.json", _report(mutants))
    test_map = _map_files(tmp_path, cover, setup)
    out = tmp_path / "plan.json"
    assert reset_plan.main(["plan", "--ui", str(report), "--test-map", str(test_map), "--out", str(out)]) == 0
    return json.loads(out.read_text(encoding="utf-8"))


def _kept(plan: dict[str, Any], module: str) -> list[str]:
    return [k["function"] for k in plan["modules"][module]["keep"]]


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


def test_only_unit_tests_are_owned(tmp_path: Path) -> None:
    integration = "tests/integration/test_i.py::test_i"
    plan = _plan_for(
        tmp_path, {_A: [_mutant(_A, 1, [], ran=[f"{_T}::test_u"])]}, {_A: {"1": [integration, f"{_T}::test_u"]}}
    )
    assert plan["modules"][_A]["delete"] == [f"{_T}::test_u"]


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
                "keep": [{"function": f"{_T}::test_keep", "ids": [f"{_T}::test_keep"], "u_prime": ["k1"]}],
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
    assert record["kept"] == [{"function": f"{_T}::test_keep", "u_prime": ["k1"]}]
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
    assert _kept(plan, _A) == [hung_test]
    assert module["delete"] == [idle]
    assert module["killed_before"] == [reset_plan.key_dict(_hung(_A, 1, [hung_test]))]


def test_a_hang_killed_mutant_also_killed_by_name_keeps_the_named_cover_and_the_hung_test_unmeasured(
    tmp_path: Path,
) -> None:
    hung_test, namer = f"{_T}::test_hung", f"{_T}::test_namer"
    named = _write(tmp_path / "named.json", _report({_A: [_mutant(_A, 1, [namer])]}))
    hung = _write(tmp_path / "hung.json", _report({_A: [_hung(_A, 1, [hung_test])]}))
    test_map = _map_files(tmp_path, {_A: {"1": [hung_test, namer]}})
    out = tmp_path / "plan.json"
    argv = ["plan", "--ui", f"{named},{hung}", "--test-map", str(test_map), "--out", str(out)]
    assert reset_plan.main(argv) == 0
    plan = json.loads(out.read_text(encoding="utf-8"))
    assert _kept(plan, _A) == [hung_test, namer]
    assert _unmeasured(plan, _A) == [hung_test]
    assert plan["modules"][_A]["delete"] == []


def test_a_hang_in_a_surviving_tier_keeps_no_unit_test(tmp_path: Path) -> None:
    unit_test = f"{_T}::test_u"
    record = _hung(_A, 1, ["tests/integration/test_i.py::test_i"], tier="integration")
    record["tiers"]["unit"] = {"verdict": "survived", "ran": 1, "ran_ids": [unit_test]}
    plan = _plan_for(tmp_path, {_A: [record]}, {_A: {"1": [unit_test]}})
    assert plan["modules"][_A]["delete"] == [unit_test]
    assert len(plan["modules"][_A]["killed_before"]) == 1


def test_plan_refuses_a_unit_hang_without_the_ids_that_ran(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    record = _hung(_A, 1, [])
    del record["tiers"]["unit"]["ran_ids"]
    report = _write(tmp_path / "ui.json", _report({_A: [record]}))
    test_map = _map_files(tmp_path, {_A: {"1": [f"{_T}::test_u"]}})
    out = tmp_path / "plan.json"
    assert reset_plan.main(["plan", "--ui", str(report), "--test-map", str(test_map), "--out", str(out)]) == 2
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


def _unmeasured(plan: dict[str, Any], module: str) -> list[str]:
    return [k["function"] for k in plan["modules"][module]["keep"] if k.get("label") == "kept: unmeasured"]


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


def test_a_test_no_mutant_ran_is_kept_and_labelled_unmeasured(tmp_path: Path) -> None:
    ran, capped = f"{_T}::test_ran", f"{_T}::test_capped_out"
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [], ran=[ran]), _mutant(_A, 2, [])]},
        {_A: {"1": [ran, capped], "2": [capped]}},
    )
    assert plan["modules"][_A]["delete"] == [ran]
    assert _unmeasured(plan, _A) == [capped]


def test_a_test_owned_by_an_unprobed_module_is_kept(tmp_path: Path) -> None:
    visitor = f"{_T}::test_owned_by_c"
    plan = _plan_for(
        tmp_path,
        {_A: [_mutant(_A, 1, [], ran=[visitor])]},
        {_A: {"1": [visitor]}, _C: {"1": [visitor], "2": [visitor]}},
    )
    assert plan["modules"][_A]["delete"] == []
    assert _kept(plan, _A) == []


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
        {_A: {"1": [deleted]}, _C: {"1": [keeper]}},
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
    ("verdict", "measured"),
    [("error", False), ("hang", False), ("survived", True), ("flaky", True)],
)
def test_only_a_run_that_gave_its_tests_an_outcome_measures_them(tmp_path: Path, verdict: str, measured: bool) -> None:
    handed = [f"{_T}::test_a", f"{_T}::test_b"]
    record = _mutant(_A, 1, [], ran=handed)
    record["tiers"]["unit"]["verdict"] = verdict
    plan = _plan_for(tmp_path, {_A: [record]}, {_A: {"1": handed}})
    assert plan["modules"][_A]["delete"] == (handed if measured else [])
    assert _unmeasured(plan, _A) == ([] if measured else handed)


def test_plan_refuses_a_run_test_with_no_recorded_ids(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    record = _mutant(_A, 1, [])
    record["tiers"] = {"unit": {"verdict": "survived", "capped": False, "ran": 2}}
    report = _write(tmp_path / "ui.json", _report({_A: [record]}))
    test_map = _map_files(tmp_path, {_A: {"1": [f"{_T}::t"]}})
    out = tmp_path / "plan.json"
    assert reset_plan.main(["plan", "--ui", str(report), "--test-map", str(test_map), "--out", str(out)]) == 2
    assert not out.exists()
    assert _A in capsys.readouterr().err
