"""Unit tests for capability_paths — per-capability targeting plumbing."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.classify.capability_paths import (
    available_capabilities,
    canonicalize_capability,
    is_capability_keyword,
)
from reporails_cli.core.platform.config.run_context import RunContext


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


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_available_capabilities_for_claude_contains_expected_keys() -> None:
    caps = available_capabilities(RunContext().rules().file_type_documents("claude"), "claude", None)
    assert "main" in caps
    assert "skills" in caps
    assert "rules" in caps
    assert "agents" in caps


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_canonicalize_singular_to_plural() -> None:
    assert canonicalize_capability(RunContext(), "skill", "claude", None) == "skills"
    assert canonicalize_capability(RunContext(), "rule", "claude", None) == "rules"
    assert canonicalize_capability(RunContext(), "agent", "claude", None) == "agents"
    assert canonicalize_capability(RunContext(), "skills", "claude", None) == "skills"  # already canonical


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_canonicalize_unknown_capability_returns_none() -> None:
    assert canonicalize_capability(RunContext(), "nonsense", "claude", None) is None


@pytest.mark.unit
@pytest.mark.subsys_classify
def test_is_capability_keyword_accepts_known_capability() -> None:
    assert is_capability_keyword(RunContext(), "skill", "claude", None)
    assert is_capability_keyword(RunContext(), "skills", "claude", None)


# ── Virtual capability: `referenced` ──────────────────────────────────


# ── Strict-main fold: `main` does NOT enumerate nested CLAUDE.md ──────
