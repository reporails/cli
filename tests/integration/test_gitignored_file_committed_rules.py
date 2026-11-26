"""The committed-only rules (`CORE:G:0011`, `CORE:G:0013`) skip a file the project's `.gitignore` lists."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli.main import app

runner = CliRunner()

RULE = ".claude/rules/local.md"
# A file a scope declares `vcs: committed` for, and one a project config adds to the rules (no declared `vcs`).
FILES = pytest.mark.parametrize("name", [RULE, "notes/local.md"])
COMMITTED_ONLY = {"CORE:G:0011", "CORE:G:0013"}

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.subsys_cli_ux,
    pytest.mark.requires_model,
    pytest.mark.skipif(shutil.which("git") is None, reason="needs git"),
]


def _project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, *, ignore: str, git: bool = True) -> None:
    """A project whose instruction file `name` holds a personal path and a phone number, whose `.gitignore` lists
    `ignore`, and which is a git repository when `git`."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    root = tmp_path / "proj"
    (root / name).parent.mkdir(parents=True)
    if name.startswith("notes/"):
        (root / ".ails").mkdir()
        (root / ".ails" / "config.yml").write_text(
            'surfaces:\n  claude.rules:\n    include: ["notes/*.md"]\n', encoding="utf-8"
        )
    (root / "CLAUDE.md").write_text("# Project\n\nRun `uv run pytest` before every commit.\n", encoding="utf-8")
    (root / name).write_text(
        "# Local\n\nThe checkout lives at /home/alice/projects/x on this machine.\n\nCall +44 20 7946 0958 first.\n",
        encoding="utf-8",
    )
    (root / ".gitignore").write_text(f"{ignore}\n", encoding="utf-8")
    if git:
        subprocess.run(["git", "init", "-q", str(root)], check=True)
    monkeypatch.chdir(root)


def _committed_only_rules(name: str) -> set[str]:
    """The committed-only rules `ails check` reports on `name`."""
    result = runner.invoke(app, ["check", "-f", "json", "--offline"])
    payload = json.loads(result.stdout)
    findings = payload["files"].get(name, {"findings": []})["findings"]
    return {finding["rule"] for finding in findings} & COMMITTED_ONLY


@FILES
@pytest.mark.parametrize("ignore", ["{name}", "{folder}/", "*.md"])
def test_a_file_the_gitignore_lists_gets_no_committed_only_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, ignore: str
) -> None:
    _project(tmp_path, monkeypatch, name, ignore=ignore.format(name=name, folder=Path(name).parent.as_posix()))

    assert _committed_only_rules(name) == set()


@FILES
def test_the_same_file_not_ignored_gets_both_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    _project(tmp_path, monkeypatch, name, ignore="other.md")

    assert _committed_only_rules(name) == COMMITTED_ONLY


@FILES
def test_outside_a_git_repository_every_file_counts_as_committed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    _project(tmp_path, monkeypatch, name, ignore=name, git=False)

    assert _committed_only_rules(name) == COMMITTED_ONLY


_PERSONAL = "# Local\n\nThe checkout lives at /home/alice/projects/x on this machine.\n\nCall +44 20 7946 0958 first.\n"


def _git_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, claude_md: str, *, ignore: str) -> Path:
    """A git project whose `CLAUDE.md` holds `claude_md` and whose `.gitignore` lists `ignore`."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    root = tmp_path / "proj"
    root.mkdir()
    (root / "CLAUDE.md").write_text(claude_md, encoding="utf-8")
    (root / ".gitignore").write_text(f"{ignore}\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    monkeypatch.chdir(root)
    return root


@pytest.mark.parametrize("ignored", [True, False])
def test_an_imported_file_git_ignores_gets_no_committed_only_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ignored: bool
) -> None:
    root = _git_project(
        tmp_path,
        monkeypatch,
        "# Project\n\nRun `uv run pytest` before every commit.\n\n@docs/local.md\n",
        ignore="docs/local.md" if ignored else "other.md",
    )
    (root / "docs").mkdir()
    (root / "docs" / "local.md").write_text(_PERSONAL, encoding="utf-8")

    assert _committed_only_rules("docs/local.md") == (set() if ignored else COMMITTED_ONLY)


@pytest.mark.parametrize("ignored", [True, False])
def test_a_file_behind_a_symlinked_folder_follows_the_ignore_verdict_of_the_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ignored: bool
) -> None:
    root = _git_project(
        tmp_path,
        monkeypatch,
        "# Project\n\nRun `uv run pytest` before every commit.\n",
        ignore=".claude/rules" if ignored else "other.md",
    )
    external = tmp_path / "ext-rules"
    external.mkdir()
    (external / "local.md").write_text(_PERSONAL, encoding="utf-8")
    (root / ".claude").mkdir()
    (root / ".claude" / "rules").symlink_to(external, target_is_directory=True)

    assert _committed_only_rules(RULE) == (set() if ignored else COMMITTED_ONLY)


def test_a_file_behind_a_linked_folder_into_an_ignored_folder_gets_no_committed_only_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _git_project(
        tmp_path, monkeypatch, "# Project\n\nRun `uv run pytest` before every commit.\n", ignore="shared/"
    )
    (root / "shared").mkdir()
    (root / "shared" / "local.md").write_text(_PERSONAL, encoding="utf-8")
    (root / ".claude").mkdir()
    (root / ".claude" / "rules").symlink_to(root / "shared", target_is_directory=True)

    assert _committed_only_rules(RULE) == set()
