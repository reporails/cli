"""Mutation-killing tests for interfaces.cli.main.

Each test reddens when a specific injected operator bug returns (verified by
scripts/mutation_probe.py). See test_heal_scope_safety.py for the heal-guard suite.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from reporails_cli.interfaces.cli import check_flow
from reporails_cli.interfaces.cli.main import app

runner = CliRunner()


def _write_long_rule(root: Path, rid: str, body: str) -> None:
    """Write a minimal rule.md under root/core/<slug>/ with the given long body."""
    slug = rid.lower().replace(":", "-")
    d = root / "core" / slug
    d.mkdir(parents=True, exist_ok=True)
    (d / "rule.md").write_text(
        "---\n"
        f'id: "{rid}"\n'
        f'title: "Rule {rid}"\n'
        "category: structure\n"
        "type: deterministic\n"
        f"slug: {slug}\n"
        "match:\n"
        "  type: main\n"
        "---\n"
        f"{body}\n",
        encoding="utf-8",
    )


# ── check() option defaults (L77-L80) ────────────────────────────────


class TestCheckOptionDefaults:
    """The boolean flags default to False; flipping a default to True changes
    behavior for every invocation that omits the flag."""

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_boolean_flags_default_false(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Kills L77-L80 `False -> True`: the captured CheckInputs carries each
        # default straight through, so a flipped default shows up here.
        captured: dict[str, object] = {}
        monkeypatch.setattr(check_flow, "run_check_flow", lambda state: captured.setdefault("state", state))

        result = runner.invoke(app, ["check"])
        assert result.exit_code == 0

        inputs = captured["state"].inputs  # type: ignore[attr-defined]
        assert inputs.ascii_mode is False  # kills L77
        assert inputs.strict is False  # kills L78
        assert inputs.verbose is False  # kills L79
        assert inputs.heal is False  # kills L80


# ── Hidden sub-apps (L180, L181) ─────────────────────────────────────


# ── explain() severity (rule-level + per-check) ─────────────────


# ── explain() frontmatter split + markup (L148, L160) ────────────────


class TestExplainDescription:
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_check_annotations_printed_literally(self) -> None:
        # The rule body / examples carry literal square brackets (e.g. the
        # `[mechanical]` check-type annotation) that Rich would consume as tags.
        # Kills L160 `markup=False -> True`: markup parsing eats the literal
        # `[mechanical]` (or raises), so it no longer appears verbatim.
        result = runner.invoke(app, ["explain", "CORE:S:0024"])
        assert result.exit_code == 0
        assert "[mechanical]" in result.stdout
