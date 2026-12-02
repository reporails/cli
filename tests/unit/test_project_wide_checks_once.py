"""Whole-project checks run once over every in-scope file, not once per owning agent."""

from __future__ import annotations

from pathlib import Path




def _two_agent_project(root: Path) -> list[tuple[str, list[Path]]]:
    claude = root / "CLAUDE.md"
    codex = root / "AGENTS.md"
    claude.write_text("# Proj\n\nUse uv.\n", encoding="utf-8")
    codex.write_text("# Proj\n\nUse uv.\n", encoding="utf-8")
    return [("claude", [claude]), ("codex", [codex])]


def _big(path: Path, size: int) -> Path:
    path.write_text("# Proj\n\n" + "".join(f"- Run `make step-{i}` before the release.\n" for i in range(size // 40)))
    return path
