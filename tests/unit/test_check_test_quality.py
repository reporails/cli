"""The test-quality floor reports each can't-fail shape and holds the shrink-only baseline."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_test_quality.py"

pytestmark = pytest.mark.module("scripts/check_test_quality.py")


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
@pytest.mark.parametrize(
    ("name", "rules"),
    [
        ("unit/test_symlink_detection.py", ["contaminated-fixture"]),
        ("integration/test_symlinks.py", ["contaminated-fixture"]),
        ("dead_link_trigger.py", []),
        ("unit/test_link_validation.py", []),
        ("links/test_symlink_inside_link_folder.py", []),
    ],
    ids=["symlink-file", "symlinks-file", "dead-link-trigger", "link-test", "link-folder"],
)
def test_link_path_exemption_does_not_cover_symlink(tmp_path, name, rules):
    source = "_PROMPT = 'See [the notes](notes.md) here'\n"
    assert _rules(tmp_path, name, source) == rules


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_capitalized_behave_decorator_marks_a_step_body(tmp_path):
    source = "from behave import Then\n\n\n@Then('ok')\ndef step_ok(ctx):\n    if ctx:\n        assert ctx.x\n"
    assert _rules(tmp_path, "steps.py", source) == ["if-guarded-assert"]


# (shape id, planted violation, expected rule, clean twin)
BRANCH_SHAPES = [
    (
        "while",
        "def test_a(x):\n    while x:\n        assert x == 1\n        break\n",
        "loop-guarded-assert",
        "def test_a(x):\n    assert x == 1\n",
    ),
    (
        "for-else",
        "def test_a(xs):\n    for x in [1]:\n        pass\n    else:\n        assert xs\n",
        "loop-guarded-assert",
        "def test_a(xs):\n    for x in [1]:\n        pass\n    assert xs\n",
    ),
    (
        "match-case",
        "def test_a(x):\n    match x:\n        case 1:\n            assert x == 1\n",
        "match-guarded-assert",
        "def test_a(x):\n    assert x == 1\n",
    ),
    (
        "try-else",
        "def test_a(x):\n    try:\n        y = int(x)\n    except ValueError:\n        y = 0\n    else:\n        assert y\n",  # noqa: E501
        "try-guarded-assert",
        "def test_a(x):\n    try:\n        y = int(x)\n        assert y\n    except ValueError:\n        y = 0\n",
    ),
    (
        "try-except",
        "def test_a(x):\n    try:\n        y = int(x)\n    except ValueError:\n        assert x == 'a'\n",
        "try-guarded-assert",
        "def test_a(x):\n    try:\n        y = int(x)\n        assert y\n    finally:\n        x = 0\n",
    ),
    (
        "try-finally",
        "def test_a(x):\n    try:\n        y = int(x)\n    finally:\n        assert x\n",
        "try-guarded-assert",
        "def test_a(x):\n    try:\n        y = int(x)\n        assert y\n    finally:\n        x = 0\n",
    ),
    (
        "if-statement-vs-conditional-expression",
        "def test_a(x):\n    if x:\n        assert x\n",
        "if-guarded-assert",
        "def test_a(x):\n    assert (x if x else x + 1)\n",
    ),
    (
        "conditional-expression-true-else-arm",
        "def test_a(x, cond):\n    assert (x == 1) if cond else True\n",
        "if-guarded-assert",
        "def test_a(x, cond):\n    assert (x == 1) if cond else x\n",
    ),
    (
        "conditional-expression-truthy-body-arm",
        "def test_a(x, cond):\n    assert 'ok' if cond else x\n",
        "if-guarded-assert",
        "def test_a(x, cond):\n    assert x if cond else x + 1\n",
    ),
]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize(
    ("source", "rule"), [(b, r) for _, b, r, _ in BRANCH_SHAPES], ids=[s[0] for s in BRANCH_SHAPES]
)
def test_branch_guarded_shape_is_reported(tmp_path, source, rule):
    assert _rules(tmp_path, "test_a.py", source) == [rule]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize("source", [c for _, _, _, c in BRANCH_SHAPES], ids=[s[0] for s in BRANCH_SHAPES])
def test_branch_guarded_clean_twin_passes(tmp_path, source):
    assert _rules(tmp_path, "test_a.py", source) == []


ALL_SHAPES = [
    (
        "loop-over-subscript",
        "def test_a(data):\n    for f in data['findings']:\n        assert f\n",
        "def test_a(data):\n    assert len(data['findings']) > 0\n    for f in data['findings']:\n        assert f\n",
    ),
    (
        "loop-over-call",
        "def test_a(items):\n    for f in sorted(items):\n        assert f\n",
        "def test_a(items):\n    ordered = sorted(items)\n    assert ordered\n    for f in ordered:\n        assert f\n",  # noqa: E501
    ),
    (
        "loop-over-method-call",
        "def test_a(d):\n    for f in d.values():\n        assert f\n",
        "def test_a(d):\n    vals = d.values()\n    assert len(vals) >= 1\n    for f in vals:\n        assert f\n",
    ),
    (
        "all-map",
        "def test_a(items):\n    assert all(map(bool, items))\n",
        "def test_a(items):\n    assert items\n    assert all(map(bool, items))\n",
    ),
    (
        "all-comprehension-over-subscript",
        "def test_a(data):\n    assert all(f for f in data['findings'])\n",
        "def test_a(data):\n    assert data['findings']\n    assert all(f for f in data['findings'])\n",
    ),
    (
        "all-comprehension-over-call",
        "def test_a(items):\n    assert all(f for f in sorted(items))\n",
        "def test_a(items):\n    assert all(f for f in (1, 2))\n",
    ),
    (
        "weak-guard-is-not-none",
        "def test_a(items):\n    assert items is not None\n    assert all(i > 0 for i in items)\n",
        "def test_a(items):\n    assert items == [1, 2]\n    assert all(i > 0 for i in items)\n",
    ),
    (
        "weak-guard-len-zero-bound",
        "def test_a(items):\n    assert len(items) >= 0\n    for i in items:\n        assert i\n",
        "def test_a(items):\n    assert 0 < len(items)\n    for i in items:\n        assert i\n",
    ),
]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize("source", [b for _, b, _ in ALL_SHAPES], ids=[s[0] for s in ALL_SHAPES])
def test_unguarded_all_shape_is_reported(tmp_path, source):
    assert _rules(tmp_path, "test_a.py", source) == ["unguarded-all"]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize("source", [c for _, _, c in ALL_SHAPES], ids=[s[0] for s in ALL_SHAPES])
def test_unguarded_all_shape_clean_twin_passes(tmp_path, source):
    assert _rules(tmp_path, "test_a.py", source) == []


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_unguarded_call_stays_reported_even_with_an_assert_on_the_same_call(tmp_path):
    source = "def test_a(items):\n    assert sorted(items)\n    for f in sorted(items):\n        assert f\n"
    assert _rules(tmp_path, "test_a.py", source) == ["unguarded-all"]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_loop_over_a_loop_variable_is_exempt(tmp_path):
    source = (
        "def test_a(groups):\n"
        "    assert groups\n"
        "    for g in groups:\n"
        "        for f in g.items:\n"
        "            assert f\n"
    )
    assert _rules(tmp_path, "test_a.py", source) == []


SKIP_SHAPES = [
    (
        "from-import",
        "from pytest import skip\n\n\ndef test_a(x):\n    skip('later')\n    assert x\n",
        "from pytest import mark\n\n\n@mark.skip(reason='later')\ndef test_a(x):\n    assert x\n",
    ),
    (
        "from-import-alias",
        "from pytest import skip as bail\n\n\ndef test_a(x):\n    bail('later')\n    assert x\n",
        "def skip(why):\n    return why\n\n\ndef test_a(x):\n    skip('later')\n    assert x\n",
    ),
    (
        "module-alias",
        "import pytest as pt\n\n\ndef test_a(x):\n    pt.skip('later')\n    assert x\n",
        "import pytest as pt\n\n\n@pt.mark.skip(reason='later')\ndef test_a(x):\n    assert x\n",
    ),
    (
        "importorskip",
        "import pytest\n\n\ndef test_a():\n    mod = pytest.importorskip('pty')\n    assert mod\n",
        "import pytest\n\npty = pytest.importorskip('pty')\n\n\ndef test_a():\n    assert pty\n",
    ),
    (
        "from-import-importorskip",
        "from pytest import importorskip\n\n\ndef test_a():\n    assert importorskip('pty')\n",
        "from pytest import importorskip\n\npty = importorskip('pty')\n\n\ndef test_a():\n    assert pty\n",
    ),
    (
        "xfail",
        "import pytest\n\n\ndef test_a(x):\n    pytest.xfail('later')\n    assert x\n",
        "import pytest\n\n\n@pytest.mark.xfail(reason='later')\ndef test_a(x):\n    assert x\n",
    ),
    (
        "skip-alias",
        "import pytest\n\n\ndef test_a(x):\n    skip = pytest.skip\n    skip('later')\n    assert x\n",
        "import pytest\n\n\ndef test_a(x):\n    skip = print\n    skip('later')\n    assert x\n",
    ),
    (
        "unittest-skiptest",
        "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.skipTest('later')\n",
        "import unittest\n\n\n@unittest.skip('later')\nclass T(unittest.TestCase):\n    def test_a(self):\n        self.assertTrue(1)\n",  # noqa: E501
    ),
]


# Real checks or sanctioned loud skips that the floor must leave alone.
NOT_REPORTED = [
    (
        "raise-assertion-error-in-if",
        "def test_a(x):\n    if x:\n        raise AssertionError('x')\n",
    ),
    (
        "raise-bare-assertion-error-in-else",
        "def test_a(x):\n    if x:\n        pass\n    else:\n        raise AssertionError\n",
    ),
    (
        "behave-context-scenario-skip",
        "from behave import given\n\n\n@given('x')\ndef step_x(context):\n    context.scenario.skip('LOUD')\n",
    ),
    (
        "behave-scenario-skip",
        "from behave import Given\n\n\n@Given('x')\ndef step_x(context):\n    scenario = context.scenario\n    scenario.skip('loud')\n",  # noqa: E501
    ),
]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize("source", [s for _, s in NOT_REPORTED], ids=[n for n, _ in NOT_REPORTED])
def test_real_check_or_loud_behave_skip_is_not_reported(tmp_path, source):
    assert _rules(tmp_path, "test_a.py", source) == []


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize("source", [b for _, b, _ in SKIP_SHAPES], ids=[s[0] for s in SKIP_SHAPES])
def test_bare_skip_shape_is_reported(tmp_path, source):
    assert _rules(tmp_path, "test_a.py", source) == ["bare-skip"]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize("source", [c for _, _, c in SKIP_SHAPES], ids=[s[0] for s in SKIP_SHAPES])
def test_bare_skip_shape_clean_twin_passes(tmp_path, source):
    assert _rules(tmp_path, "test_a.py", source) == []


FIXTURE_SHAPES = [
    (
        "constant-plus",
        "_BASE = 'intro '\n_PROMPT = _BASE + 'See [notes](notes.md)'\n",
        "_BASE = 'intro '\n_PROMPT = _BASE + 'See [docs](https://example.com)'\n",
    ),
    (
        "f-string",
        "_BASE = 'notes.md'\n_PROMPT = f'See [notes]({_BASE})'\n",
        "_BASE = 'https://example.com'\n_PROMPT = f'See [notes]({_BASE})'\n",
    ),
    (
        "format",
        "_PROMPT = 'See [notes]({})'.format('notes.md')\n",
        "_PROMPT = 'See [notes]({})'.format('#top')\n",
    ),
    (
        "dedent",
        "import textwrap\n\n_PROMPT = textwrap.dedent('''\n    See [notes](notes.md)\n''')\n",
        "import textwrap\n\n_PROMPT = textwrap.dedent('''\n    See nothing here\n''')\n",
    ),
    (
        "constant-chain",
        "_a = '[notes](notes.md)'\n_B = _a\n",
        "_a = 'plain'\n_B = _a\n",
    ),
]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize("source", [b for _, b, _ in FIXTURE_SHAPES], ids=[s[0] for s in FIXTURE_SHAPES])
def test_built_contaminated_fixture_is_reported(tmp_path, source):
    rules = _rules(tmp_path, "test_a.py", source)
    assert rules
    assert set(rules) == {"contaminated-fixture"}


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize("source", [c for _, _, c in FIXTURE_SHAPES], ids=[s[0] for s in FIXTURE_SHAPES])
def test_built_fixture_clean_twin_passes(tmp_path, source):
    assert _rules(tmp_path, "test_a.py", source) == []


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_reseed_for_rule_change_requires_a_reason_and_rewrites_with_growth(tmp_path, capsys):
    module = _load()
    root = _tree(tmp_path, "test_a.py", "def test_a(x):\n    assert x\n")
    assert module.main(["--root", str(root), "--seed"]) == 0
    baseline = root / "tests" / "test_quality_baseline.json"
    _tree(tmp_path, "test_a.py", "def test_a(x):\n    if x:\n        assert x\n")
    assert module.main(["--root", str(root), "--reseed-for-rule-change"]) == 1
    assert json.loads(baseline.read_text(encoding="utf-8")) == {}
    assert module.main(["--root", str(root), "--reseed-for-rule-change", "--reason", "rule extended"]) == 0
    assert json.loads(baseline.read_text(encoding="utf-8")) == {"tests/test_a.py::if-guarded-assert": 1}
    assert "if-guarded-assert: 0 -> 1" in capsys.readouterr().out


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


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.parametrize(
    "source",
    [
        "P = object()\n_PROMPT = 'See [n](n.md) {0.name}'.format(P)\n",
        "ROW = 1\n_PROMPT = 'See [n](n.md) {0[a]}'.format(ROW)\n",
    ],
    ids=["attribute-lookup", "item-lookup"],
)
def test_unresolvable_format_call_does_not_crash_and_is_still_evaluated(tmp_path, source):
    assert _rules(tmp_path, "test_a.py", source) == ["contaminated-fixture"]


GUARDED = "def test_a(x):\n    if x:\n        assert x\n"
CLEAN = "def test_a(x):\n    assert x\n"


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_default_run_fails_when_a_baseline_key_is_above_the_current_count(tmp_path, capsys):
    module = _load()
    root = _tree(tmp_path, "test_a.py", GUARDED)
    assert module.main(["--root", str(root), "--seed"]) == 0
    _tree(tmp_path, "test_a.py", CLEAN)
    capsys.readouterr()
    assert module.main(["--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert "tests/test_a.py::if-guarded-assert" in out
    assert "--update-baseline" in out


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_default_run_fails_for_a_baseline_key_of_a_deleted_file(tmp_path, capsys):
    module = _load()
    root = _tree(tmp_path, "test_a.py", GUARDED)
    assert module.main(["--root", str(root), "--seed"]) == 0
    (root / "tests" / "test_a.py").unlink()
    _tree(tmp_path, "test_b.py", CLEAN)
    capsys.readouterr()
    assert module.main(["--root", str(root)]) == 1
    assert "tests/test_a.py::if-guarded-assert" in capsys.readouterr().out


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_update_baseline_lowers_counts_prunes_dead_keys_and_refuses_growth(tmp_path):
    module = _load()
    two = GUARDED + GUARDED.replace("test_a", "test_c")
    root = _tree(tmp_path, "test_a.py", two)
    _tree(tmp_path, "test_d.py", GUARDED)
    assert module.main(["--root", str(root), "--seed"]) == 0
    _tree(tmp_path, "test_a.py", GUARDED)
    (root / "tests" / "test_d.py").unlink()
    baseline = root / "tests" / "test_quality_baseline.json"
    assert module.main(["--root", str(root), "--update-baseline"]) == 0
    assert json.loads(baseline.read_text(encoding="utf-8")) == {"tests/test_a.py::if-guarded-assert": 1}
    assert module.main(["--root", str(root)]) == 0
    _tree(tmp_path, "test_a.py", two)
    before = baseline.read_text(encoding="utf-8")
    assert module.main(["--root", str(root), "--update-baseline"]) == 1
    assert baseline.read_text(encoding="utf-8") == before
