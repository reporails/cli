"""Tests for core/client_checks.py — D-level checks."""

from __future__ import annotations

import pytest

from reporails_cli.core.lint.client_checks import _check_unformatted_code
from reporails_cli.core.platform.dto.ruleset import Atom, AtomSlots, FileRecord, RulesetMap, RulesetSummary


def _make_map(atoms: list[Atom]) -> RulesetMap:
    """Build a minimal RulesetMap from atoms."""
    return RulesetMap(
        schema_version="1.0.0",
        embedding_model="test",
        generated_at="2026-01-01T00:00:00Z",
        files=(FileRecord(path="test.md", content_hash="sha256:abc"),),
        atoms=tuple(atoms),
        summary=RulesetSummary(n_atoms=len(atoms), n_charged=0, n_neutral=0),
    )


def _atom(line: int, charge_value: int, position_index: int = 0, **kwargs: object) -> Atom:
    """Build a minimal Atom for testing."""
    charge = {-1: "CONSTRAINT", 0: "NEUTRAL", 1: "DIRECTIVE"}[charge_value]
    return Atom(
        line=line,
        text=kwargs.get("text", f"test atom at line {line}"),  # type: ignore[arg-type]
        kind="excitation",
        charge=charge,
        charge_value=charge_value,
        modality="direct",
        specificity="named",
        position_index=position_index,
        file_path="test.md",
        **{k: v for k, v in kwargs.items() if k != "text"},  # type: ignore[arg-type]
    )


def _scoped_atom(line: int, charge_value: int, text: str, condition_words: int) -> Atom:
    """A conditional atom as the charge path reads it: its condition is the first `condition_words` words."""
    return _atom(
        line,
        charge_value,
        text=text,
        scope_conditional=True,
        plain_text=text,
        slots=AtomSlots(scope_span=(0, condition_words)),
    )


class TestLibraryNameInProse:
    """A library or web-API name in prose is a finding only when the file backticks it elsewhere."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.module("src/reporails_cli/core/lint/client_checks.py")
    @pytest.mark.parametrize(("name", "known"), [("FastAPI", "fastapi"), ("WebSocket", "WebSocket")])
    def test_a_name_backticked_elsewhere_in_the_file_draws_the_finding(self, name: str, known: str) -> None:
        text = f"The service is built with {name} for streaming."
        atoms = [_atom(1, +1, text=text, unformatted_code=[known]), _atom(5, +1, named_tokens=[name])]
        findings = _check_unformatted_code(atoms, "a.md", [text])
        assert [f.message.split("'")[1] for f in findings] == [name]
