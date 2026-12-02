"""A separate repository inside a git project is not part of the project."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.pipeline.mapping import discover_scope
from reporails_cli.core.platform.config.run_context import RunContext

_SKILL = "---\nname: s\ndescription: Does one thing.\n---\n\n# S\n"


def _write(path: Path, text: str = "# Doc\n\n- Use uv.\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _repo_files(folder: Path) -> list[Path]:
    return [
        _write(folder / "CLAUDE.md"),
        _write(folder / ".claude" / "rules" / "x.md"),
        _write(folder / ".claude" / "skills" / "s" / "SKILL.md", _SKILL),
        _write(folder / ".claude" / "agents" / "a.md", "---\nname: a\ndescription: An agent.\n---\n\n# A\n"),
    ]


def _discovered(target: Path) -> set[Path]:
    return {p.resolve() for p in discover_scope(RunContext(), target, "", [], []).files}


def _project(root: Path) -> Path:
    (root / ".git").mkdir(parents=True)
    _write(root / "CLAUDE.md")
    _write(root / ".claude" / "rules" / "own.md")
    return root


def _paths(files: list[Path]) -> set[Path]:
    return {p.resolve() for p in files}
