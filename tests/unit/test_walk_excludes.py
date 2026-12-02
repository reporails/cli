"""Every walker enters exactly the directories its resolved exclude set leaves in."""

from __future__ import annotations

from pathlib import Path

import pytest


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
