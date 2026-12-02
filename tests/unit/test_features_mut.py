"""Mutation-killing tests for discovery/features.py.

Seam tests over the filesystem feature detectors: hooks detection, settings-hooks parsing, and directory-content checks.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from reporails_cli.core.discovery.features import _hooks_key_is_set, detect_features_filesystem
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


# ──────────────────────────────────────────────────────────────────
# is_under  (L205 except → False)
# ──────────────────────────────────────────────────────────────────
