"""A sentence giving several instructions maps to one instruction each."""

from __future__ import annotations


from reporails_cli.core.mapper import bio_pipeline
from reporails_cli.core.mapper.instructions import instruction_texts
from reporails_cli.core.mapper.parse import tokenize
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.ruleset import Atom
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
