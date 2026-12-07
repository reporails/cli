"""Guard: a suite run from a git hook writes nothing into the repository the hook ran for.

A hook exports `GIT_DIR`; a scenario's `git init` / `git config` under it rewrote the host
repository's own identity, and every later commit there carried the test author.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCENARIO = "The --strict flag turns findings into a non-zero CI gate"


@pytest.mark.integration
@pytest.mark.subsys_gates
@pytest.mark.module("tests/suite_env.py")
@pytest.mark.skipif(sys.platform == "win32", reason="the git hooks that export GIT_DIR run on POSIX")
def test_behave_run_under_hook_git_dir_leaves_host_config_unchanged(tmp_path: Path) -> None:
    behave = shutil.which("behave")
    assert behave is not None, "behave is not installed in this environment"
    host = tmp_path / "host"
    subprocess.run(["git", "init", "-q", str(host)], check=True)
    before = (host / ".git" / "config").read_text(encoding="utf-8")

    run = subprocess.run(
        [behave, "tests/behave/check.feature", "-n", SCENARIO, "-f", "progress"],
        cwd=REPO,
        env={**os.environ, "GIT_DIR": str(host / ".git")},
        capture_output=True,
        text=True,
        timeout=300,
    )

    assert run.returncode == 0, run.stdout + run.stderr
    assert "1 scenario passed" in run.stdout, run.stdout  # the scenario ran its git steps
    assert (host / ".git" / "config").read_text(encoding="utf-8") == before
