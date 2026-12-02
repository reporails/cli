"""Unit tests for capability_paths — per-capability targeting plumbing."""

from __future__ import annotations

from pathlib import Path




def _make_skill(root: Path, name: str) -> Path:
    skill_dir = root / ".claude" / "skills" / name
    skill_dir.mkdir(parents=True, exist_ok=True)
    skill_file = skill_dir / "SKILL.md"
    skill_file.write_text(f"# {name}\n\nA skill.\n", encoding="utf-8")
    return skill_file


def _make_rule(root: Path, name: str) -> Path:
    rules_dir = root / ".claude" / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    rule_file = rules_dir / f"{name}.md"
    rule_file.write_text(f"# {name}\n\nA rule.\n", encoding="utf-8")
    return rule_file


# ── Virtual capability: `referenced` ──────────────────────────────────


# ── Strict-main fold: `main` does NOT enumerate nested CLAUDE.md ──────
