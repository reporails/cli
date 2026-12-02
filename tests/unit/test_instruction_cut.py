"""A sentence giving several instructions maps to one instruction each."""

from __future__ import annotations

import pytest

from reporails_cli.core.lint.client_checks import run_client_checks
from reporails_cli.core.mapper import bio_pipeline
from reporails_cli.core.mapper.instructions import instruction_texts
from reporails_cli.core.mapper.parse import tokenize
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.ruleset import Atom, FileRecord, RulesetMap, RulesetSummary
from tests.fake_models import no_models


def _pieces(sentence: str) -> list[str]:
    return instruction_texts(sentence)


def _mapped(md: str) -> list[Atom]:
    atoms = bio_pipeline.apply_multislot(list(tokenize(md, RunContext().home().cache_dir)), no_models(), RunContext())
    for a in atoms:
        a.file_path = "test.md"
    return [a for a in atoms if a.kind != "heading"]


def _charged(atoms: list[Atom]) -> list[str]:
    return [a.text for a in atoms if a.charge_value != 0]


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.requires_model
def test_the_mapped_sentence_is_reported_once_naming_its_instructions() -> None:
    atoms = _mapped("# Rules\n\nValidate the input and sanitize the output.\n")
    ruleset = RulesetMap(
        schema_version="1.0.0",
        embedding_model="test",
        generated_at="2026-01-01T00:00:00Z",
        files=(FileRecord(path="test.md", content_hash="sha256:abc"),),
        atoms=tuple(atoms),
        summary=RulesetSummary(n_atoms=len(atoms), n_charged=0, n_neutral=0),
    )
    [finding] = [f for f in run_client_checks(ruleset.atoms_by_file) if f.rule == "CORE:C:0058"]
    assert finding.line == 3
    assert "2 instructions" in finding.message
    assert '"Validate the input" / "and sanitize the output."' in finding.message
