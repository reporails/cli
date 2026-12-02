"""Unit tests for focus_expansion — subagent→skill preload resolution."""

from __future__ import annotations

from pathlib import Path




def _make_agent_file(root: Path, name: str, skills: list[str] | None = None) -> Path:
    agents_dir = root / ".claude" / "agents"
    agents_dir.mkdir(parents=True, exist_ok=True)
    agent_file = agents_dir / f"{name}.md"
    fm_lines = [
        "---",
        f"name: {name}",
        "description: Test agent",
    ]
    if skills is not None:
        fm_lines.append(f"skills: {skills}")
    fm_lines.append("---")
    fm_lines.append("")
    fm_lines.append("# Body")
    agent_file.write_text("\n".join(fm_lines), encoding="utf-8")
    return agent_file


def _make_skill(root: Path, name: str) -> Path:
    skill_dir = root / ".claude" / "skills" / name
    skill_dir.mkdir(parents=True, exist_ok=True)
    skill_file = skill_dir / "SKILL.md"
    skill_file.write_text(f"# {name}\n\nA skill.\n", encoding="utf-8")
    return skill_file
