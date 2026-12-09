"""Release gate scripts: CI-to-gate parity and the CHANGELOG section rule."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import check_gate_parity  # noqa: E402

EXTRA_STEP = "      - name: Extra\n        run: uv run poe test_foo\n"


def _copy_tree(dest: Path) -> Path:
    """The workflow and gate files the parity check reads, copied under dest."""
    for rel in (*(w for w, _ in check_gate_parity.WORKFLOWS), *check_gate_parity.GATE_SCRIPTS):
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, target)
    return dest


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _changelog_check(repo: Path, version: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPTS / "check_changelog_section.sh"), version],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "init")
    (tmp_path / "CHANGELOG.md").write_text("# Changelog\n\n## 1.0.0\n\n- first\n")
    return tmp_path


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/check_gate_parity.py")
def test_parity_passes_on_the_real_repo_files() -> None:
    assert check_gate_parity.missing_checks(ROOT) == []


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/check_gate_parity.py")
def test_parity_flags_a_ci_step_the_gate_does_not_run(tmp_path: Path) -> None:
    root = _copy_tree(tmp_path)
    ci = root / ".github/workflows/ci.yml"
    marker = "      - name: Test markers\n"
    ci.write_text(ci.read_text().replace(marker, EXTRA_STEP + marker, 1))
    assert check_gate_parity.missing_checks(root) == [".github/workflows/ci.yml: poe:test_foo"]


MOVED_SMOKE = "  must in_free uv run poe test_smoke || return 1\n"
LANE_1 = "( lane lane-1 static release )"
LANE_2 = "( lane lane-2 model-free model-backed )"


def _edit_gate(root: Path, old: str, new: str) -> None:
    gate = root / "scripts/release-gates.sh"
    text = gate.read_text()
    assert old in text
    gate.write_text(text.replace(old, new, 1))


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/check_gate_parity.py")
def test_parity_flags_a_leg_no_lane_launches(tmp_path: Path) -> None:
    root = _copy_tree(tmp_path)
    _edit_gate(root, LANE_2, "( lane lane-2 model-free )")
    assert check_gate_parity.missing_checks(root) == [".github/workflows/ci.yml: pytest:model-backed"]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/check_gate_parity.py")
def test_parity_flags_a_check_that_only_a_non_launched_function_runs(tmp_path: Path) -> None:
    root = _copy_tree(tmp_path)
    _edit_gate(root, MOVED_SMOKE, "")
    gate = root / "scripts/release-gates.sh"
    gate.write_text(gate.read_text() + "\nleg_unused() {\n" + MOVED_SMOKE + "}\n")
    assert check_gate_parity.missing_checks(root) == [".github/workflows/ci.yml: poe:test_smoke"]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/check_gate_parity.py")
def test_parity_reports_a_lane_naming_an_undefined_leg(tmp_path: Path) -> None:
    root = _copy_tree(tmp_path)
    _edit_gate(root, LANE_2, "( lane lane-2 model-free model-backed ghost-leg )")
    assert check_gate_parity.missing_checks(root) == [
        "scripts/release-gates.sh: lane names leg 'ghost-leg' with no leg_ghost_leg function"
    ]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/check_gate_parity.py")
def test_parity_main_exits_non_zero_when_the_gate_has_no_lane_line(tmp_path: Path) -> None:
    root = _copy_tree(tmp_path)
    _edit_gate(root, LANE_1, "")
    _edit_gate(root, LANE_2, "")
    assert check_gate_parity.main([str(root)]) == 1


UNRECOGNISED_STEPS = (
    "uv run pytest tests/contract",
    "uv run behave tests/behave",
    "uv run poe test_foo && uv run poe test_bar",
    "uv run ruff format --check",
)


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/check_gate_parity.py")
@pytest.mark.parametrize("command", UNRECOGNISED_STEPS)
def test_parity_reports_an_unrecognised_ci_step_as_unknown(tmp_path: Path, command: str) -> None:
    root = _copy_tree(tmp_path)
    ci = root / ".github/workflows/ci.yml"
    marker = "      - name: Test markers\n"
    step = f"      - name: Extra\n        run: {command}\n"
    ci.write_text(ci.read_text().replace(marker, step + marker, 1))
    assert check_gate_parity.missing_checks(root) == [f".github/workflows/ci.yml: unknown:{command}"]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/check_gate_parity.py")
def test_parity_skips_setup_lines_and_comments() -> None:
    command = "# note\nuv sync --locked\nln -s /a /b\nuv run poe lint\n"
    assert check_gate_parity.checks_in_command(command) == ["poe:lint"]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/check_changelog_section.sh")
@pytest.mark.skipif(sys.platform == "win32", reason="the check is a bash script")
def test_changelog_check_refuses_an_untagged_version_without_a_section(repo: Path) -> None:
    result = _changelog_check(repo, "2.0.0")
    assert (result.returncode, "2.0.0" in result.stderr, "CHANGELOG.md" in result.stderr) == (1, True, True)


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/check_changelog_section.sh")
@pytest.mark.skipif(sys.platform == "win32", reason="the check is a bash script")
def test_changelog_check_passes_with_the_section(repo: Path) -> None:
    assert _changelog_check(repo, "1.0.0").returncode == 0


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/check_changelog_section.sh")
@pytest.mark.skipif(sys.platform == "win32", reason="the check is a bash script")
def test_changelog_check_passes_when_the_tag_exists(repo: Path) -> None:
    _git(repo, "tag", "2.0.0")
    assert _changelog_check(repo, "2.0.0").returncode == 0
