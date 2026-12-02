"""Unit tests for scripts/mutation_probe.py — pytest exit-code classification.

`scripts/mutation_probe.py` is a standalone dev-tooling script, not part of the
`reporails_cli` package, so it is loaded via `importlib` from its file path rather
than imported by dotted name.

RED/GREEN story: `run_tests` bucketed ANY
non-zero `pytest` exit code as `"caught"`. pytest exits 4 (usage error, e.g. a
target path that does not exist) and 5 (no tests collected) mean the *invocation*
failed, not that a mutant reddened a real assertion. Before the fix, a typo'd or
renamed target produced a fabricated 100% kill-rate — `KILL-RATE: 2/2 caught` on
a target `does_not_exist.py` that was never actually run.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

_SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts" / "mutation_probe.py"
_spec = importlib.util.spec_from_file_location("mutation_probe_under_test", _SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
mutation_probe = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = mutation_probe
_spec.loader.exec_module(mutation_probe)


class _FakeCompletedProcess:
    def __init__(self, returncode: int) -> None:
        self.returncode = returncode
        self.stdout = ""
        self.stderr = ""


# --- --confirm-kills and --validation-stamp, driven by fake killing commands (no real suite) ---

# A fake killer: exits per `mode` by reading the probed module (mutated when it holds "!=") and
# counting its own calls in files beside it, so a flake can be scripted deterministically.
_FAKE_KILLER = """
import sys
from pathlib import Path

here = Path(__file__).parent
mode = (here / "mode").read_text().strip()
mutated = "!=" in (here / "mod.py").read_text()
key = "mutated" if mutated else "clean"
counter = here / f"{key}.count"
n = int(counter.read_text()) if counter.exists() else 0
counter.write_text(str(n + 1))
if mode == "kills":
    sys.exit(1 if mutated else 0)
if mode == "flake_on_mutant":  # the first mutated run fails, later ones pass
    sys.exit(1 if mutated and n == 0 else 0)
if mode == "red_when_unmutated_rerun":  # green once (validation), then red on a clean tree
    sys.exit(1 if mutated or n > 0 else 0)
sys.exit(0)
"""


@pytest.fixture
def fake_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "mod.py").write_text("def f(a):\n    return a == 1\n")
    (tmp_path / "fake.py").write_text(_FAKE_KILLER)
    (tmp_path / "mode").write_text("kills")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _probe(monkeypatch: pytest.MonkeyPatch, project: Path, *extra: str, command_tail: str = "") -> int:
    command = f"{sys.executable} {project / 'fake.py'}{command_tail}"
    default_operators = [] if "--operators" in extra else ["--operators", "swap"]
    argv = ["mutation_probe.py", str(project / "mod.py"), "--cmd", command, "5", *default_operators, *extra]
    monkeypatch.setattr(sys, "argv", argv)
    return int(mutation_probe.main())


def _json_args(project: Path, *extra: str) -> tuple[str, ...]:
    return ("--json", str(project / "out.json"), *extra)


def _verdicts(project: Path) -> list[str]:
    return [str(r["verdict"]) for r in json.loads((project / "out.json").read_text())["mutants"]]


# --- operator classes: the stage-skip mutants (delete-call, early-return, force-branch) ---

_STAGES = '''\
def run(x):
    """Run the stages."""
    validate(x)
    if x > 1:
        return load(x)
    return None


def gen():
    yield 1


async def arun(x):
    await go(x)
    return 1
'''


def _mutants(source: str, operator: str) -> list[tuple[int, str]]:
    """(row, mutated source) for every site of one operator class."""
    sites = mutation_probe.mutation_sites(source, (operator,))
    return [(s.row, mutation_probe.apply_site(source, s)) for s in sites]


class TestValidationStamp:
    @pytest.fixture
    def repo(self, fake_project: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        for key in ("AUTHOR", "COMMITTER"):
            monkeypatch.setenv(f"GIT_{key}_NAME", "t")
            monkeypatch.setenv(f"GIT_{key}_EMAIL", "t@example.com")
        (fake_project / "other.txt").write_text("x")
        (fake_project / ".gitignore").write_text("*.count\nout.json\nstamp.json\n")
        for cmd in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "init"]):
            subprocess.run(["git", *cmd], cwd=fake_project, check=True)
        return fake_project

    def _run(self, monkeypatch, project, capsys, **kw) -> str:
        _probe(monkeypatch, project, "--validation-stamp", str(project / "stamp.json"), **kw)
        return str(capsys.readouterr().out)


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.skipif(sys.platform != "win32", reason="splits with the Windows command-line parser")
def test_windows_join_then_split_returns_the_same_argv() -> None:
    argv = ["C:\\my dir\\\\", 'x"y', "--tags=@a and not @b"]
    assert mutation_probe._split_command(mutation_probe._join_command(argv)) == argv


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.skipif(sys.platform != "win32", reason="splits with the Windows command-line parser")
def test_windows_split_keeps_a_quoted_tag_expression_whole() -> None:
    argv = mutation_probe._split_command('behave tests\\behave --tags="@offline and not @slow"')
    assert argv == ["behave", "tests\\behave", "--tags=@offline and not @slow"]


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.skipif(sys.platform != "win32", reason="splits with the Windows command-line parser")
def test_windows_scoped_command_drops_the_backslashed_feature_directory() -> None:
    scoped = mutation_probe._split_command(
        mutation_probe._scoped_command("behave tests\\behave --stop", ["f.feature:3"])
    )
    assert scoped == ["behave", "--stop", "f.feature:3"]
