"""One Instruction Per Sentence (CORE:C:0058): a sentence holding more than one instruction."""

from __future__ import annotations

import pytest

from reporails_cli.core.lint.client_checks import run_client_checks
from reporails_cli.core.platform.dto.ruleset import Atom, FileRecord, RulesetMap, RulesetSummary

pytestmark = pytest.mark.module("src/reporails_cli/core/lint/client_checks.py")

RULE = "CORE:C:0058"


def _map(atoms: list[Atom]) -> RulesetMap:
    return RulesetMap(
        schema_version="1.0.0",
        embedding_model="test",
        generated_at="2026-01-01T00:00:00Z",
        files=(FileRecord(path="test.md", content_hash="sha256:abc"),),
        atoms=tuple(atoms),
        summary=RulesetSummary(n_atoms=len(atoms), n_charged=0, n_neutral=0),
    )


def _atom(line: int, text: str, charge_value: int = 1, fmt: str = "prose", kind: str = "excitation") -> Atom:
    charge = {-1: "CONSTRAINT", 0: "NEUTRAL", 1: "DIRECTIVE"}[charge_value]
    return Atom(
        line=line,
        text=text,
        kind=kind,
        charge=charge,
        charge_value=charge_value,
        modality="direct" if charge_value else "none",
        specificity="abstract",
        format=fmt,
        file_path="test.md",
    )


def _packed(atoms: list[Atom]) -> list[tuple[int, str]]:
    return [(f.line, f.message) for f in run_client_checks(_map(atoms).atoms_by_file) if f.rule == RULE]


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_task_checkbox_and_bold_before_punctuation_are_left_out_of_the_names() -> None:
    [(_, message)] = _packed([_atom(3, "[ ] Install it with **uv**,"), _atom(3, "then run the tests.")])
    assert '("Install it with uv," / "then run the tests.")' in message
