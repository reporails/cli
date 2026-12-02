"""One Instruction Per Sentence (CORE:C:0058): a sentence holding more than one instruction."""

from __future__ import annotations

import pytest

from reporails_cli.core.lint.client_checks import run_client_checks
from reporails_cli.core.platform.dto.ruleset import Atom, FileRecord, RulesetMap, RulesetSummary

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
def test_a_label_read_apart_from_its_instruction_is_not_a_second_instruction() -> None:
    found = _packed([_atom(6, "`feedback_no_kill.md` —"), _atom(6, "Never kill a process you did not spawn.", -1)])
    assert found == []


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_the_same_instructions_in_their_own_sentences_are_not_reported() -> None:
    assert _packed([_atom(3, "Validate the input."), _atom(3, "Sanitize the output.")]) == []


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_sentence_read_as_one_instruction_is_not_reported() -> None:
    assert _packed([_atom(3, "Use `uv` to install packages, add dependencies, and run scripts.")]) == []


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_bold_lead_label_is_left_out_of_the_named_instructions() -> None:
    atoms = [
        _atom(3, "**Category reclassification**: determine the next slot,"),
        _atom(3, "move the rule directory with `git mv`,"),
        _atom(3, "update every check ID prefix."),
    ]
    [(_, message)] = _packed(atoms)
    assert "3 instructions" in message
    assert '("determine the next slot," / "move the rule directory with `git mv`," / "update every' in message


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_task_checkbox_and_bold_before_punctuation_are_left_out_of_the_names() -> None:
    [(_, message)] = _packed([_atom(3, "[ ] Install it with **uv**,"), _atom(3, "then run the tests.")])
    assert '("Install it with uv," / "then run the tests.")' in message


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_statement_beside_an_instruction_is_not_counted() -> None:
    found = _packed([_atom(3, "The tool reads the file,", charge_value=0), _atom(3, "so run it first.")])
    assert found == []
