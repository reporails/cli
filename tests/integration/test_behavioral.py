"""Behavioral tests — verify user-facing CLI contracts.

These tests exercise the CLI the way a user would, checking that commands
produce the expected outputs, exit codes, and side effects.

Every test here represents a contract we promise to users.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli.main import app

runner = CliRunner()


def _rules_installed() -> bool:
    from reporails_cli.core.platform.config.config import get_rules_path

    return (get_rules_path() / "core").exists()


requires_rules = pytest.mark.skipif(
    not _rules_installed(),
    reason="Rules framework not installed",
)

_onnx_path = (
    Path(__file__).resolve().parents[2]
    / "src"
    / "reporails_cli"
    / "bundled"
    / "models"
    / "minilm-l6-v2"
    / "onnx"
    / "model.onnx"
)
_has_onnx_model = _onnx_path.exists()
requires_model = pytest.mark.skipif(not _has_onnx_model, reason="Bundled ONNX model not available")


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _clear_caches() -> None:
    """Clear module-level caches between tests."""


@pytest.fixture
def minimal_project(tmp_path: Path) -> Path:
    """Bare project with both AGENTS.md and CLAUDE.md — L2 project.

    AGENTS.md is scanned by the generic default (no --agent).
    CLAUDE.md is scanned when tests pass --agent claude.
    """
    p = tmp_path / "proj"
    p.mkdir()
    content = "# My Project\n\nProject description.\n\n## Commands\n\n- `make build`\n"
    (p / "AGENTS.md").write_text(content)
    (p / "CLAUDE.md").write_text(content)
    return p


@pytest.fixture
def structured_project(tmp_path: Path) -> Path:
    """CLAUDE.md + rules dir — L3 project."""
    p = tmp_path / "proj"
    p.mkdir()
    (p / "CLAUDE.md").write_text(
        "# My Project\n\nProject description.\n\n"
        "## Commands\n\n- `make build`\n- `make test`\n\n"
        "## Architecture\n\nModular design.\n\n"
        "## Constraints\n\n- NEVER commit secrets\n"
    )
    rules = p / ".claude" / "rules"
    rules.mkdir(parents=True)
    (rules / "testing.md").write_text("# Testing\n\n- MUST write tests\n")
    return p


@pytest.fixture
def nested_project(tmp_path: Path) -> Path:
    """Parent project with child subdirectory — tests scope isolation.

    Structure:
        parent/
        ├── .git/
        ├── CLAUDE.md          (should NOT be scanned when targeting child)
        └── child/
            └── CLAUDE.md      (should be scanned)
    """
    parent = tmp_path / "parent"
    parent.mkdir()
    (parent / ".git").mkdir()
    (parent / "CLAUDE.md").write_text("# Parent\n\nParent instructions.\n")

    child = parent / "child"
    child.mkdir()
    (child / "CLAUDE.md").write_text("# Child\n\nChild instructions.\n\n## Commands\n\n- `make build`\n")
    return child


@pytest.fixture
def empty_project(tmp_path: Path) -> Path:
    """Empty directory — no instruction files."""
    p = tmp_path / "empty"
    p.mkdir()
    return p


@pytest.fixture
def multi_file_project(tmp_path: Path) -> Path:
    """Project with multiple instruction files."""
    p = tmp_path / "proj"
    p.mkdir()
    (p / "CLAUDE.md").write_text("# Main\n\nMain instructions.\n")
    (p / "AGENTS.md").write_text("# Agents\n\nGeneric agent instructions.\n")
    return p


# ===========================================================================
# CHECK COMMAND — JSON Output Schema
# (Exit codes covered by smoke tests: strict, missing path, no files)
# ===========================================================================


# ===========================================================================
# CHECK COMMAND — Scan Scope
# ===========================================================================


# ===========================================================================
# CHECK COMMAND — Text Output
# ===========================================================================


# ===========================================================================
# CHECK COMMAND — Multiple Files
# ===========================================================================


# ===========================================================================
# CHECK COMMAND — Score Consistency
# ===========================================================================


# ===========================================================================
# CHECK COMMAND — Agent Flag
# ===========================================================================


# ===========================================================================
# CHECK COMMAND — Agent Cross-Validation
# ===========================================================================


# ===========================================================================
# CHECK COMMAND — Agent Matrix (derived from config.yml, not manual)
# ===========================================================================


# Agents whose first instruction pattern is YAML, not markdown — skip file-detection
# test since the rules engine expects markdown content.
_YAML_AGENTS: set[str] = set()


# ===========================================================================
# CHECK COMMAND — File Target
# ===========================================================================


# ===========================================================================
# CHECK COMMAND — Content Check Verification
# ===========================================================================


# CHECK COMMAND — Config Integration
# ===========================================================================


# ===========================================================================
# HEAL COMMAND
# ===========================================================================


class TestHealCommand:
    """ails check --heal must auto-fix and report remaining violations."""

    @pytest.fixture(autouse=True)
    def _authed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """--heal is an authenticated affordance; these tests exercise the fix path, so authenticate."""
        monkeypatch.setenv("AILS_API_KEY", "test-key-heal")

    # test_heal_missing_path covered by smoke tests

    @pytest.mark.subsys_cli_ux
    @pytest.mark.subsys_heal
    @pytest.mark.integration
    @pytest.mark.subsys_lint
    @pytest.mark.subsys_diagnostic
    @pytest.mark.module("src/reporails_cli/core/heal/apply.py", "src/reporails_cli/interfaces/cli/heal.py")
    @requires_model
    @requires_rules
    def test_heal_anonymous_is_refused(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Anonymous (no key) gets the diagnosis but not the fix — `--heal` returns an auth notice."""
        monkeypatch.delenv("AILS_API_KEY", raising=False)  # the class-level `_authed` fixture sets one
        monkeypatch.setenv("HOME", str(tmp_path / "home"))  # and no stored sign-in is read either
        monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
        p = tmp_path / "proj"
        p.mkdir()
        (p / "CLAUDE.md").write_text("# My Project\n\nA project.\n")
        result = runner.invoke(app, ["check", str(p), "--heal", "-f", "json"])
        assert "heal_requires_auth" in result.output
        # Regression: the free diagnosis JSON must still be emitted for an
        # anonymous `--heal -f json` — a machine consumer that adds --heal previously
        # lost all diagnostic data and got only the auth error.
        assert '"offline"' in result.output and '"files"' in result.output
