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

import ast
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

pytestmark = pytest.mark.module("scripts/mutation_probe.py")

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


class TestRunTestsExitCodeClassification:
    """`run_tests` must distinguish a broken invocation from a real verdict."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.parametrize("returncode", [3, 4, 5])
    def test_usage_or_collection_error_is_never_reported_as_caught(self, returncode: int) -> None:
        # Kills the "any non-zero -> caught" bug: exit 4 (usage error, e.g. a
        # nonexistent target) and 5 (no tests collected) must NOT read as a kill.
        with patch.object(mutation_probe.subprocess, "run", return_value=_FakeCompletedProcess(returncode)):
            verdict = mutation_probe.run_tests("tests/unit/does_not_exist.py")
        assert verdict not in ("caught", "survived")
        assert verdict == "error"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_real_test_failure_is_still_caught(self) -> None:
        # Control: a genuine assertion failure (exit 1) is still a kill.
        with patch.object(mutation_probe.subprocess, "run", return_value=_FakeCompletedProcess(1)):
            verdict = mutation_probe.run_tests("tests/unit/some_real_test.py")
        assert verdict == "caught"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_clean_pass_is_survived(self) -> None:
        # Control: exit 0 is still a survivor, not swept into the new error bucket.
        with patch.object(mutation_probe.subprocess, "run", return_value=_FakeCompletedProcess(0)):
            verdict = mutation_probe.run_tests("tests/unit/some_real_test.py")
        assert verdict == "survived"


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


class TestOperatorClasses:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_delete_call_turns_a_bare_call_statement_into_pass(self) -> None:
        mutants = _mutants(_STAGES, "delete-call")
        assert [row for row, _ in mutants] == [3]  # `validate(x)` only: not the docstring, `await go(x)` or `return`
        mutated = mutants[0][1]
        ast.parse(mutated)
        assert mutated.splitlines()[2] == "    pass"
        assert "validate" not in mutated

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_early_return_goes_after_the_docstring_and_skips_generators(self) -> None:
        mutants = _mutants(_STAGES, "early-return")
        assert [row for row, _ in mutants] == [3, 14]  # run() and arun(); the generator gen() has no site
        first = mutants[0][1]
        ast.parse(first)
        assert first.splitlines()[1:4] == ['    """Run the stages."""', "    return", "    validate(x)"]
        ast.parse(mutants[1][1])  # the async function parses too

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_force_branch_forces_the_test_false_and_true(self) -> None:
        mutants = _mutants(_STAGES, "force-branch")
        assert [row for row, _ in mutants] == [4, 4]
        texts = sorted(m.splitlines()[3] for _, m in mutants)
        assert texts == ["    if False:", "    if True:"]
        for _, mutated in mutants:
            ast.parse(mutated)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_force_branch_skips_a_test_already_constant(self) -> None:
        mutants = _mutants("if True:\n    pass\n", "force-branch")
        assert [m.splitlines()[0] for _, m in mutants] == ["if False:"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_swap_sites_still_found_through_the_shared_apply_path(self) -> None:
        mutants = _mutants("def f(a):\n    return a == 1\n", "swap")
        assert [m for _, m in mutants] == ["def f(a):\n    return a != 1\n"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_multiline_call_and_non_ascii_text_are_replaced_whole(self) -> None:
        source = 'def f():\n    s = "é"; stage(\n        1,\n    )\n'
        mutants = _mutants(source, "delete-call")
        assert [m for _, m in mutants] == ['def f():\n    s = "é"; pass\n']

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_unknown_operator_class_exits_naming_the_allowed_ones(self, fake_project, monkeypatch) -> None:
        with pytest.raises(SystemExit) as exc:
            _probe(monkeypatch, fake_project, "--operators", "bogus")
        message = str(exc.value)
        assert "bogus" in message
        assert mutation_probe.OPERATORS
        for name in mutation_probe.OPERATORS:
            assert name in message

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_json_summary_counts_planted_killed_survived_per_class(self, fake_project, monkeypatch) -> None:
        (fake_project / "mod.py").write_text("def f(a):\n    g(a)\n    return a == 1\n")
        # the fake killer reds only on a mutant holding `!=`: the swap is killed, the stage-skip mutants survive
        _probe(monkeypatch, fake_project, "--operators", "swap,delete-call,early-return", *_json_args(fake_project))
        payload = json.loads((fake_project / "out.json").read_text())
        assert payload["summary"] == {
            "swap": {"planted": 1, "killed": 1, "survived": 0},
            "delete-call": {"planted": 1, "killed": 0, "survived": 1},
            "early-return": {"planted": 1, "killed": 0, "survived": 1},
        }
        assert {r["operator"] for r in payload["mutants"]} == {"swap", "delete-call", "early-return"}


class TestConfirmKills:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_stable_kill_stays_caught_and_reruns(self, fake_project, monkeypatch, capsys):
        assert _probe(monkeypatch, fake_project, *_json_args(fake_project, "--confirm-kills", "2")) == 0
        assert _verdicts(fake_project) == ["caught"]
        # mutant run + 2 re-runs on the mutant; validation + 1 unmutated confirmation on the clean tree
        assert (fake_project / "mutated.count").read_text() == "3"
        assert (fake_project / "clean.count").read_text() == "2"
        assert "KILL-RATE: 1/1 caught" in capsys.readouterr().out

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_mutant_that_passes_on_rerun_is_flaky(self, fake_project, monkeypatch, capsys):
        (fake_project / "mode").write_text("flake_on_mutant")
        _probe(monkeypatch, fake_project, *_json_args(fake_project, "--confirm-kills", "1"))
        assert _verdicts(fake_project) == ["flaky"]
        out = capsys.readouterr().out
        assert "KILL-RATE: 0/0 caught" in out and "1 flaky" in out
        assert "FLAKY" in out and "2:" in out  # line:col of the `==` token

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_unmutated_rerun_that_fails_is_flaky(self, fake_project, monkeypatch):
        (fake_project / "mode").write_text("red_when_unmutated_rerun")
        _probe(monkeypatch, fake_project, *_json_args(fake_project, "--confirm-kills", "1"))
        assert _verdicts(fake_project) == ["flaky"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_without_the_flag_a_flaky_kill_counts_caught(self, fake_project, monkeypatch):
        (fake_project / "mode").write_text("flake_on_mutant")
        _probe(monkeypatch, fake_project, *_json_args(fake_project))
        assert _verdicts(fake_project) == ["caught"]
        assert (fake_project / "mutated.count").read_text() == "1"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_survivor_is_never_rerun(self, fake_project, monkeypatch):
        (fake_project / "mode").write_text("passes")
        _probe(monkeypatch, fake_project, *_json_args(fake_project, "--confirm-kills", "3"))
        assert _verdicts(fake_project) == ["survived"]
        assert (fake_project / "mutated.count").read_text() == "1"


class TestConfirmKillsSets:
    """`confirm_kills` on sets of failing ids, the helper the per-test attribution shares with the probe."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_failure_kept_only_when_every_rerun_fails_it_and_the_unmutated_run_passes_it(self):
        confirmed, flaky = mutation_probe.confirm_kills(
            {"a", "b", "c"},
            rerun_mutant=lambda: {"a", "b"},
            rerun_unmutated=lambda: {"b"},
            reruns=1,
        )
        assert confirmed == {"a"}
        assert flaky == {"b", "c"}

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_unmutated_run_is_skipped_once_nothing_is_left_to_confirm(self):
        calls: list[str] = []

        def unmutated() -> set[str]:
            calls.append("unmutated")
            return set()

        confirmed, flaky = mutation_probe.confirm_kills({"a"}, lambda: set(), unmutated, reruns=2)
        assert confirmed == set()
        assert flaky == {"a"}
        assert calls == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_zero_reruns_confirms_nothing_and_runs_nothing(self):
        def boom() -> set[str]:
            raise AssertionError("no re-run expected")

        assert mutation_probe.confirm_kills({"a"}, boom, boom, reruns=0) == ({"a"}, set())


class TestRestored:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_source_is_put_back_when_the_body_raises(self, tmp_path):
        module = tmp_path / "m.py"
        module.write_text("original")
        with pytest.raises(RuntimeError, match="boom"), mutation_probe.restored(module, "original"):
            module.write_text("mutant")
            raise RuntimeError("boom")
        assert module.read_text() == "original"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.skipif(sys.platform == "win32", reason="SIGTERM has no handler hook on Windows")
    def test_source_is_put_back_when_sigterm_kills_the_run(self, tmp_path):
        module = tmp_path / "m.py"
        module.write_text("original")
        script = (
            "import importlib.util, os, signal, sys\n"
            f"spec = importlib.util.spec_from_file_location('mp', {str(_SCRIPT_PATH)!r})\n"
            "mp = importlib.util.module_from_spec(spec)\n"
            "sys.modules['mp'] = mp\n"
            "spec.loader.exec_module(mp)\n"
            "from pathlib import Path\n"
            f"path = Path({str(module)!r})\n"
            "with mp.restored(path, 'original'):\n"
            "    path.write_text('mutant')\n"
            "    os.kill(os.getpid(), signal.SIGTERM)\n"
        )
        done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)
        assert done.returncode == 130, done.stderr
        assert module.read_text() == "original"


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
    def test_second_probe_skips_validation(self, repo, monkeypatch, capsys):
        assert "validation: RAN" in self._run(monkeypatch, repo, capsys)
        assert (repo / "clean.count").read_text() == "1"
        assert "validation: SKIPPED" in self._run(monkeypatch, repo, capsys)
        assert (repo / "clean.count").read_text() == "1"  # no second validation run
        assert (repo / "mod.py").read_text() == "def f(a):\n    return a == 1\n"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_change_outside_the_module_revalidates(self, repo, monkeypatch, capsys):
        self._run(monkeypatch, repo, capsys)
        (repo / "other.txt").write_text("changed")
        assert "validation: RAN" in self._run(monkeypatch, repo, capsys)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_different_command_revalidates(self, repo, monkeypatch, capsys):
        self._run(monkeypatch, repo, capsys)
        assert "validation: RAN" in self._run(monkeypatch, repo, capsys, command_tail=" extra")

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_new_head_revalidates(self, repo, monkeypatch, capsys):
        self._run(monkeypatch, repo, capsys)
        (repo / "other.txt").write_text("changed")
        subprocess.run(["git", "commit", "-qam", "next"], cwd=repo, check=True)
        assert "validation: RAN" in self._run(monkeypatch, repo, capsys)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_red_validation_writes_no_stamp(self, repo, monkeypatch):
        (repo / "mode").write_text("red_when_unmutated_rerun")
        (repo / "clean.count").write_text("1")  # the clean run is already red
        assert _probe(monkeypatch, repo, "--validation-stamp", str(repo / "stamp.json")) == 1
        assert not (repo / "stamp.json").exists()


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_posix_command_splits_quotes_and_joins_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mutation_probe, "_WINDOWS", False)
    assert mutation_probe._split_command("a 'b c' d") == ["a", "b c", "d"]
    assert mutation_probe._command_args("a 'b c'") == ["a", "b c"]
    argv = ["x y", "--tags=@a and not @b"]
    assert mutation_probe._split_command(mutation_probe._join_command(argv)) == argv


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
