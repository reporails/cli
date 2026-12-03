"""The release gate's retry and failure record, driven end to end through the real `scripts/release-gates.sh`.

The script runs in a scratch git repo with a stub `uv` that maps the gate's commands onto real pytest runs over
a tiny project, so what is under test is the script's own record and retry logic, which no upper tier reaches
without running a whole release gate.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

STUB_UV = f"""#!/usr/bin/env bash
case "$1 $2" in
  "cache dir" | "python dir") echo "$STUB_HOME"; exit 0 ;;
esac
if [ "$1" = run ] && [ "$2" = pytest ]; then
  shift 2
  exec {sys.executable} -m pytest "$@"
fi
if [ "$1" = run ] && [ "$2" = poe ] && [ "$3" = test_unit ]; then
  shift 3
  exec {sys.executable} -m pytest tests/unit "$@"
fi
exit 0
"""

PYTEST_INI = "[pytest]\nmarkers =\n    requires_model: needs the model\n    slow: slow tier\n"

# Fails only beside the planted flag, which is untracked: the model-free tree never has it.
MODEL_TEST = (
    "from pathlib import Path\n\nimport pytest\n\n\n"
    "@pytest.mark.requires_model\n"
    "def test_needs_model():\n"
    '    assert not (Path(__file__).parents[2] / "model_fail.flag").exists()\n'
)


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


def _commit(repo: Path, message: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _write_tests(repo: Path, body: str) -> None:
    (repo / "tests/unit/test_x.py").write_text(body)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A scratch repo carrying the real gate script, a stub `uv` and a tiny pytest project."""
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    (root / "tests/unit").mkdir(parents=True)
    (root / "tests/integration").mkdir(parents=True)
    (root / "tests/integration/test_stub.py").write_text("def test_stub():\n    pass\n")
    for name in ("release-gates.sh", "behave_parallel.py"):
        shutil.copy(ROOT / "scripts" / name, root / "scripts" / name)
    (root / "scripts/pre-release-check.sh").write_text("exit 0\n")
    (root / "pytest.ini").write_text(PYTEST_INI)
    (root / ".gitignore").write_text("tmp/\n.pytest_cache/\n__pycache__/\nmodel_fail.flag\n")
    (root / "tests/unit/test_model.py").write_text(MODEL_TEST)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    uv = bin_dir / "uv"
    uv.write_text(STUB_UV)
    uv.chmod(0o755)
    _git(root, "init", "-q")
    return root


def _gate(repo: Path) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["PATH"] = f"{repo.parent / 'bin'}:{env['PATH']}"
    env["STUB_HOME"] = str(repo.parent / "uvdir")
    return subprocess.run(
        ["bash", "scripts/release-gates.sh"], cwd=repo, env=env, capture_output=True, text=True, check=False
    )


def _record(repo: Path, sha: str, leg: str, *items: str) -> None:
    state = repo / ".git/release-gates"
    state.mkdir(exist_ok=True)
    lines = [f"sha {sha}", f"leg {leg}", "step planted", *(f"item {item}" for item in items)]
    (state / "last-failure").write_text("\n".join(lines) + "\n")


def _record_lines(repo: Path) -> list[str]:
    return (repo / ".git/release-gates/last-failure").read_text().splitlines()


def _record_items(repo: Path) -> list[str]:
    return [line for line in _record_lines(repo) if line.startswith("item ")]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_a_recorded_test_that_no_longer_exists_does_not_wedge_the_retry(repo: Path) -> None:
    _write_tests(repo, "def test_new():\n    pass\n")
    head = _commit(repo, "the test is called test_new")
    _record(repo, head, "model-free", "tests/unit/test_x.py::test_old")

    done = _gate(repo)

    assert "not found" not in done.stdout + done.stderr
    assert done.returncode == 0, done.stdout + done.stderr
    assert (repo / ".git/ails-release-gates-passed").read_text().strip() == head


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_b_a_model_backed_record_the_marker_expression_deselects_is_not_a_failure(repo: Path) -> None:
    _write_tests(repo, "def test_plain():\n    pass\n")
    head = _commit(repo, "a plain test")
    _record(repo, head, "model-backed", "tests/unit/test_x.py::test_plain")

    done = _gate(repo)

    assert done.returncode == 0, done.stdout + done.stderr
    assert (repo / ".git/ails-release-gates-passed").read_text().strip() == head


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_c_a_retry_that_still_fails_rewrites_the_record_at_head_with_its_own_item(repo: Path) -> None:
    _write_tests(repo, "def test_broken():\n    assert False\n\n\ndef test_fixed():\n    pass\n")
    head = _commit(repo, "one test still fails")
    _record(repo, head, "model-free", "tests/unit/test_x.py::test_broken", "tests/unit/test_x.py::test_fixed")

    done = _gate(repo)

    assert done.returncode == 1
    assert "leg 'retry' failed at" in done.stderr
    assert _record_lines(repo)[:2] == [f"sha {head}", "leg model-free"]
    assert _record_items(repo) == ["item tests/unit/test_x.py::test_broken"]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_a_failing_parametrized_test_in_a_class_is_recorded_under_its_node_id(repo: Path) -> None:
    _write_tests(
        repo,
        "import pytest\n\n\nclass TestGroup:\n"
        '    @pytest.mark.parametrize("value", ["a.b", "c d"])\n'
        "    def test_param(self, value):\n"
        '        assert value != "a.b"\n',
    )
    head = _commit(repo, "a parametrized test fails")

    done = _gate(repo)

    assert done.returncode == 1
    assert _record_lines(repo)[:2] == [f"sha {head}", "leg model-free"]
    assert _record_items(repo) == ["item tests/unit/test_x.py::TestGroup::test_param[a.b]"]


@pytest.mark.unit
@pytest.mark.subsys_gates
def test_d_the_record_holds_only_the_failing_legs_own_items_not_hand_run_leftovers(repo: Path) -> None:
    _write_tests(repo, "def test_plain():\n    pass\n")
    head = _commit(repo, "a plain test")
    (repo / "model_fail.flag").write_text("")
    (repo / ".pytest_cache/v/cache").mkdir(parents=True)
    (repo / ".pytest_cache/v/cache/lastfailed").write_text(
        '{"tests/unit/test_review_parts.py::test_plan_covers_every_commit": true}'
    )
    (repo / "tmp/behave-junit").mkdir(parents=True)
    (repo / "tmp/behave-junit/TESTS-worker-0-server_gate.xml").write_text(
        '<testsuite><testcase classname="server_gate" name="a scenario" time="1" status="failed"/></testsuite>'
    )

    done = _gate(repo)

    assert done.returncode == 1
    assert _record_lines(repo)[:2] == [f"sha {head}", "leg model-backed"]
    assert _record_items(repo) == ["item tests/unit/test_model.py::test_needs_model"]
