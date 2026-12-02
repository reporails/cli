"""Mutation-killing tests for discovery/features.py.

Seam tests over the filesystem feature detectors: hooks detection, settings-hooks parsing, and directory-content checks.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.discovery.agents import detect_agents
from reporails_cli.core.discovery.exclusions import no_exclusions, with_named
from reporails_cli.core.discovery.features import _detect_auto_memory, _hooks_key_is_set, detect_features_filesystem
from reporails_cli.core.discovery.walk import is_under
from reporails_cli.core.pipeline.mapping import resolve_agent_filters
from reporails_cli.core.platform.config.run_context import RunContext


def _agent(files: list[Path]) -> SimpleNamespace:
    return SimpleNamespace(instruction_files=files, rule_files=[], stands_for="")


def _claude_agent() -> SimpleNamespace:
    """A minimal detected-agent stand-in that resolves against the real bundled
    claude config.yml — the mcp/hooks surface checks read `agent_type.id` to load
    that agent's own file-type patterns."""
    return SimpleNamespace(agent_type=SimpleNamespace(id="claude"), instruction_files=[], rule_files=[], stands_for="")


# ──────────────────────────────────────────────────────────────────
# hooks detection  (L158, L159)
# ──────────────────────────────────────────────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_hooks_detected_from_settings_json_alone(tmp_path: Path) -> None:
    claude = tmp_path / ".claude"
    claude.mkdir()
    (claude / "settings.json").write_text('{"hooks": {"PreToolUse": []}}')
    feats = detect_features_filesystem(RunContext(), tmp_path, agents=[_claude_agent()])
    # Only settings.json carries hooks (no hooks dir, no settings.local) → True.
    assert feats.hook_files == (tmp_path / ".claude/settings.json",)  # kills L158 and L159 (both or→and)


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_bare_mcp_json_with_no_detected_agent_grants_no_hooks(tmp_path: Path) -> None:
    """A bare `.mcp.json` with no detected agent grants no capability — the gate
    reads a detected agent's own config.yml, never a raw top-level filename."""
    (tmp_path / ".mcp.json").write_text("{}")
    feats = detect_features_filesystem(RunContext(), tmp_path, agents=[])
    assert feats.hook_files == ()


# ──────────────────────────────────────────────────────────────────
# _hooks_key_is_set  (L175, L181, L182)
# ──────────────────────────────────────────────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_hooks_key_is_set_missing_file_is_false(tmp_path: Path) -> None:
    assert _hooks_key_is_set(tmp_path / "nope.json", {}) is False  # kills L175


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_hooks_key_is_set_malformed_json_is_false(tmp_path: Path) -> None:
    p = tmp_path / "settings.json"
    p.write_text("{ not valid json")
    assert _hooks_key_is_set(p, {}) is False  # kills L181


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_hooks_key_is_set_dict_without_hooks_is_false(tmp_path: Path) -> None:
    p = tmp_path / "settings.json"
    p.write_text('{"other": 1}')
    assert _hooks_key_is_set(p, {}) is False  # kills L182 and→or


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_hooks_key_is_set_dict_with_hooks_is_true(tmp_path: Path) -> None:
    p = tmp_path / "settings.json"
    p.write_text('{"hooks": {"PreToolUse": []}}')
    assert _hooks_key_is_set(p, {}) is True


# ──────────────────────────────────────────────────────────────────
# _detect_auto_memory  (L193)
# ──────────────────────────────────────────────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_detect_auto_memory_absent_dir_is_false(tmp_path: Path) -> None:
    # tmp_path's slug has no ~/.claude/projects/<slug>/memory dir → False.
    assert _detect_auto_memory(RunContext().home().user_home, tmp_path) is False  # kills L193 False→True


# ──────────────────────────────────────────────────────────────────
# is_under  (L205 except → False)
# ──────────────────────────────────────────────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_is_under_unresolvable_path_is_false(tmp_path: Path) -> None:
    # A null-byte path raises ValueError on resolve → the guard must return False.
    assert is_under(Path("bad\x00path"), tmp_path) is False  # kills L205


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_symlink_loop_in_the_scanned_tree_is_skipped_not_fatal(tmp_path: Path) -> None:
    """A circular symlink named like an instruction file never stops level detection."""
    (tmp_path / "CLAUDE.md").write_text("# Project\n\nAlways run tests.\n", encoding="utf-8")
    loop = tmp_path / "loop"
    loop.mkdir()
    (loop / "CLAUDE.md").symlink_to("x")
    (loop / "x").symlink_to("CLAUDE.md")
    assert is_under(loop / "CLAUDE.md", tmp_path) is False
    features = detect_features_filesystem(RunContext(), tmp_path)
    assert features.has_instruction_file is True


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_an_agent_held_only_for_a_named_file_adds_no_surfaces_of_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A project named from a parent no agent uses: its `CLAUDE.md` gives L1, a sibling's sub-agents add nothing."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    named = tmp_path / "proj" / "CLAUDE.md"
    named.parent.mkdir()
    named.write_text("# Project\n\nRun `uv run pytest` before every commit.\n", encoding="utf-8")
    agents = tmp_path / "other" / ".claude" / "agents"
    agents.mkdir(parents=True)
    (agents / "reviewer.md").write_text("---\nname: reviewer\ndescription: Reviews.\n---\nReview it.\n")
    run = RunContext()
    exclusions = with_named(no_exclusions(tmp_path), [named])
    filtered = resolve_agent_filters(
        run, "", detect_agents(run, tmp_path), tmp_path, exclusions, named_as_given=[named]
    )
    features = detect_features_filesystem(run, tmp_path, agents=filtered[3], exclusions=exclusions)
    assert features.has_instruction_file is True
    assert features.has_subagents is False
