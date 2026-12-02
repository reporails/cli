"""Every walker enters exactly the directories its resolved exclude set leaves in."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import (
    parse_run_exclusions,
)
from reporails_cli.core.discovery.plugin_roots import find_plugin_roots

_NOISE = (".git", "node_modules", "__pycache__")


class _PruneNothing:
    """A pruner that skips no folder."""

    def prunes(self, path: str, name: str, real: str) -> bool:
        return False


def _tree(root: Path) -> None:
    (root / "CLAUDE.md").write_text("x\n", encoding="utf-8")
    for name in (*_NOISE, "docs", "scratch"):
        (root / name).mkdir()
        (root / name / "CLAUDE.md").write_text("x\n", encoding="utf-8")
        (root / name / "note.md").write_text("x\n", encoding="utf-8")


def _rel(root: Path, paths: object) -> set[str]:
    return {p.relative_to(root).as_posix() for p in paths}  # type: ignore[attr-defined]


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_plugin_root_search_honours_the_exclude_set(tmp_path: Path) -> None:
    for name in ("vendored", "mine"):
        (tmp_path / name / ".claude-plugin").mkdir(parents=True)
        (tmp_path / name / ".claude-plugin" / "plugin.json").write_text("{}", encoding="utf-8")
    assert find_plugin_roots(
        tmp_path, ".claude-plugin/plugin.json", parse_run_exclusions(tmp_path, ["vendored"], ())
    ) == [tmp_path / "mine"]


def _vendored_plugin(project: Path) -> None:
    manifest = project / "pkg" / "vendored" / "demo" / ".claude-plugin" / "plugin.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text('{"name": "demo", "description": "Demo plugin"}\n', encoding="utf-8")
    skill = manifest.parents[1] / "skills" / "fmt" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text("---\nname: fmt\ndescription: Formats files\n---\n\nRun `ruff format`.\n", encoding="utf-8")


@pytest.fixture
def listed(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The path of every directory a walk lists."""
    from reporails_cli.core.discovery import walk

    paths: list[str] = []
    real = walk.list_dir

    def counting(path: str) -> object:
        paths.append(path)
        return real(path)

    monkeypatch.setattr(walk, "list_dir", counting)
    return paths


def _docs_tree(root: Path) -> None:
    for rel in ("pkg/docs/a.md", "docs/b.md", "pkg/keep/c.md"):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("x\n", encoding="utf-8")
