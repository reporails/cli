"""`git_check_ignore` asks git once per batch of paths and keeps the answers for the run."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from reporails_cli.core.platform.adapters import git_ignore

pytestmark = [
    pytest.mark.unit,
    pytest.mark.subsys_classify,
    pytest.mark.skipif(shutil.which("git") is None, reason="needs git"),
]


@pytest.fixture
def runs(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """The commands `git_check_ignore` starts, each still run."""
    started: list[list[str]] = []
    real = git_ignore.run_program

    def counting(cmd: list[str], **kwargs: object):  # type: ignore[no-untyped-def]
        started.append(cmd)
        return real(cmd, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(git_ignore, "run_program", counting)
    return started


def _repository(root: Path) -> Path:
    (root / "a").mkdir(parents=True)
    for name in ("one.md", "two.md", "a/three.md", "a/kept.md"):
        (root / name).write_text("x\n")
    (root / ".gitignore").write_text("one.md\na/three.md\n")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root


def _git(*args: str) -> None:
    subprocess.run(
        ["git", "-c", "protocol.file.allow=always", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        check=True,
        capture_output=True,
    )
