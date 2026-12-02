"""`git_check_ignore` asks git once per batch of paths and keeps the answers for the run."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from reporails_cli.core.platform.adapters import git_ignore
from reporails_cli.core.platform.adapters.git_ignore import git_check_ignore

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


def test_one_process_answers_a_whole_batch_and_a_repeat_asks_none(tmp_path: Path, runs: list[list[str]]) -> None:
    root = _repository(tmp_path / "proj")
    paths = [root / "one.md", root / "two.md", root / "a" / "three.md", root / "a" / "kept.md"]
    adapter = git_check_ignore()

    assert adapter(root, paths) == {root / "one.md", root / "a" / "three.md"}
    assert adapter(root, paths) == {root / "one.md", root / "a" / "three.md"}
    assert len(runs) == 1


def test_a_file_git_tracks_is_not_ignored(tmp_path: Path) -> None:
    root = _repository(tmp_path / "proj")
    subprocess.run(["git", "-C", str(root), "add", "-f", "one.md"], check=True)

    assert git_check_ignore()(root, [root / "one.md"]) == frozenset()


def test_a_file_beyond_a_linked_folder_does_not_stop_the_rest_of_the_batch(tmp_path: Path) -> None:
    root = _repository(tmp_path / "proj")
    (root / "link").symlink_to(root / "a", target_is_directory=True)

    ignored = git_check_ignore()(root, [root / "link" / "kept.md", root / "one.md", tmp_path / "outside.md"])

    assert ignored == {root / "one.md"}


def test_a_file_beyond_a_linked_folder_the_gitignore_lists_is_ignored(tmp_path: Path, runs: list[list[str]]) -> None:
    root = _repository(tmp_path / "proj")
    (root / "link").symlink_to(root / "a", target_is_directory=True)
    (root / "other").symlink_to(root / "a", target_is_directory=True)
    (root / ".gitignore").write_text("link\n")

    ignored = git_check_ignore()(root, [root / "link" / "kept.md", root / "other" / "kept.md", root / "two.md"])

    assert ignored == {root / "link" / "kept.md"}
    assert len(runs) == 1


def test_outside_a_git_repository_nothing_is_ignored_and_git_is_not_asked(
    tmp_path: Path, runs: list[list[str]]
) -> None:
    root = tmp_path / "plain"
    root.mkdir()
    (root / ".gitignore").write_text("one.md\n")
    (root / "one.md").write_text("x\n")

    assert git_check_ignore()(root, [root / "one.md"]) == frozenset()
    assert runs == []


def test_git_that_cannot_start_ignores_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _repository(tmp_path / "proj")
    monkeypatch.setattr(git_ignore, "run_program", lambda *args, **kwargs: None)

    assert git_check_ignore()(root, [root / "one.md"]) == frozenset()


def test_a_file_behind_a_linked_folder_into_an_ignored_folder_is_ignored(tmp_path: Path) -> None:
    root = _repository(tmp_path / "proj")
    (root / "shared").mkdir()
    (root / "shared" / "x.md").write_text("x\n")
    (root / ".gitignore").write_text("shared/\n")
    (root / "link").symlink_to(root / "shared", target_is_directory=True)

    assert git_check_ignore()(root, [root / "link" / "x.md", root / "two.md"]) == {root / "link" / "x.md"}


def _git(*args: str) -> None:
    subprocess.run(
        ["git", "-c", "protocol.file.allow=always", "-c", "user.name=t", "-c", "user.email=t@t", *args],
        check=True,
        capture_output=True,
    )


def test_a_project_inside_another_repository_is_asked_in_its_own_repository(tmp_path: Path) -> None:
    outer = tmp_path / "outer"
    inner = outer / "tmp" / "proj"
    inner.mkdir(parents=True)
    (outer / ".gitignore").write_text("tmp/\n")
    (inner / "CLAUDE.md").write_text("x\n")
    (inner / "kept.md").write_text("x\n")
    (inner / ".gitignore").write_text("kept.md\n")
    _git("init", "-q", str(outer))
    _git("init", "-q", str(inner))

    assert git_check_ignore()(inner, [inner / "CLAUDE.md", inner / "kept.md"]) == {inner / "kept.md"}


def test_a_path_inside_a_submodule_costs_only_that_path(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    library = tmp_path / "library"
    library.mkdir()
    (library / "CLAUDE.md").write_text("x\n")
    _git("init", "-q", str(library))
    _git("-C", str(library), "add", "CLAUDE.md")
    _git("-C", str(library), "commit", "-q", "-m", "x")
    root = tmp_path / "proj"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "CLAUDE.md").write_text("x\n")
    (root / ".gitignore").write_text("pkg/\n")
    _git("init", "-q", str(root))
    _git("-C", str(root), "submodule", "add", "-q", str(library), "sub")

    with caplog.at_level("WARNING"):
        ignored = git_check_ignore()(root, [root / "sub" / "CLAUDE.md", root / "pkg" / "CLAUDE.md"])

    assert ignored == {root / "pkg" / "CLAUDE.md"}
    assert caplog.records == []
