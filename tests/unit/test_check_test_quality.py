"""The test-quality floor reports each can't-fail shape and holds the shrink-only baseline."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_test_quality.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_test_quality_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _tree(tmp_path: Path, name: str, source: str) -> Path:
    path = tmp_path / "tests" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    return tmp_path


def _rules(tmp_path: Path, name: str, source: str) -> list[str]:
    module = _load()
    return [v.rule for v in module.check(_tree(tmp_path, name, source))]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_if_guarded_assert_is_reported(tmp_path):
    source = "def test_a(x):\n    if x:\n        assert x == 1\n"
    assert _rules(tmp_path, "test_a.py", source) == ["if-guarded-assert"]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_if_guarded_assert_clean_twin_passes(tmp_path):
    source = "def test_a(x):\n    assert x\n    assert x == 1\n"
    assert _rules(tmp_path, "test_a.py", source) == []


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_if_guarded_assert_reported_in_behave_step(tmp_path):
    source = "@then('ok')\ndef step_ok(context):\n    if context:\n        assert context.x\n"
    assert _rules(tmp_path, "steps.py", source) == ["if-guarded-assert"]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_unguarded_all_is_reported(tmp_path):
    source = "def test_a(items):\n    assert all(i > 0 for i in items)\n"
    assert _rules(tmp_path, "test_a.py", source) == ["unguarded-all"]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_unguarded_all_clean_twin_passes(tmp_path):
    source = "def test_a(items):\n    assert items\n    assert all(i > 0 for i in items)\n"
    assert _rules(tmp_path, "test_a.py", source) == []


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_unguarded_assert_loop_is_reported(tmp_path):
    source = "def test_a(result):\n    for f in result.findings:\n        assert f.line\n"
    assert _rules(tmp_path, "test_a.py", source) == ["unguarded-all"]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_guarded_assert_loop_clean_twin_passes(tmp_path):
    source = (
        "def test_a(result):\n"
        "    assert len(result.findings) > 0\n"
        "    for f in result.findings:\n"
        "        assert f.line\n"
    )
    assert _rules(tmp_path, "test_a.py", source) == []


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_bare_skip_is_reported(tmp_path):
    source = "import pytest\n\n\ndef test_a(x):\n    pytest.skip('later')\n    assert x\n"
    assert _rules(tmp_path, "test_a.py", source) == ["bare-skip"]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_skip_marker_clean_twin_passes(tmp_path):
    source = "import pytest\n\n\n@pytest.mark.skip(reason='later')\ndef test_a(x):\n    assert x\n"
    assert _rules(tmp_path, "test_a.py", source) == []


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_contaminated_fixture_is_reported(tmp_path):
    source = "_PROMPT = 'See [the notes](notes.md) here'\n"
    assert _rules(tmp_path, "test_a.py", source) == ["contaminated-fixture"]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_contaminated_fixture_clean_twin_passes(tmp_path):
    source = "_PROMPT = 'See [the docs](https://example.com) and [top](#top)'\n"
    assert _rules(tmp_path, "test_a.py", source) == []


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_contaminated_fixture_allowed_in_link_file(tmp_path):
    source = "_PROMPT = 'See [the notes](notes.md) here'\n"
    assert _rules(tmp_path, "test_dead_link.py", source) == []


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_baseline_growth_exits_one(tmp_path):
    module = _load()
    root = _tree(tmp_path, "test_a.py", "def test_a(x):\n    assert x\n")
    assert module.main(["--root", str(root), "--seed"]) == 0
    _tree(tmp_path, "test_a.py", "def test_a(x):\n    if x:\n        assert x\n")
    assert module.main(["--root", str(root)]) == 1


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_baseline_matching_tree_exits_zero(tmp_path):
    module = _load()
    root = _tree(tmp_path, "test_a.py", "def test_a(x):\n    if x:\n        assert x\n")
    assert module.main(["--root", str(root), "--seed"]) == 0
    assert module.main(["--root", str(root)]) == 0


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_update_baseline_refuses_growth_and_keeps_file(tmp_path):
    module = _load()
    root = _tree(tmp_path, "test_a.py", "def test_a(x):\n    assert x\n")
    assert module.main(["--root", str(root), "--seed"]) == 0
    baseline = root / "tests" / "test_quality_baseline.json"
    before = baseline.read_text(encoding="utf-8")
    _tree(tmp_path, "test_a.py", "def test_a(x):\n    if x:\n        assert x\n")
    assert module.main(["--root", str(root), "--update-baseline"]) == 1
    assert baseline.read_text(encoding="utf-8") == before


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_update_baseline_records_shrinkage(tmp_path):
    module = _load()
    root = _tree(tmp_path, "test_a.py", "def test_a(x):\n    if x:\n        assert x\n")
    assert module.main(["--root", str(root), "--seed"]) == 0
    _tree(tmp_path, "test_a.py", "def test_a(x):\n    assert x\n")
    assert module.main(["--root", str(root), "--update-baseline"]) == 0
    baseline = root / "tests" / "test_quality_baseline.json"
    assert json.loads(baseline.read_text(encoding="utf-8")) == {}


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_violation_line_names_path_line_rule(tmp_path, capsys):
    module = _load()
    root = _tree(tmp_path, "test_a.py", "def test_a(x):\n    if x:\n        assert x\n")
    assert module.main(["--root", str(root)]) == 1
    assert capsys.readouterr().out.splitlines()[0].startswith("tests/test_a.py:3 if-guarded-assert ")
