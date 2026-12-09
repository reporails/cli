"""Unit tests for heal mechanical fixers — backtick-wrap link-context guard."""

from __future__ import annotations

import pytest

from reporails_cli.core.heal.mechanical_fixers import (
    fix_italic_constraints,
)
from reporails_cli.core.mapper.annotate import check_specificity
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.ruleset import Atom

pytestmark = pytest.mark.module("src/reporails_cli/core/heal/mechanical_fixers.py")


def _atom(line: int, text: str, tokens: list[str], fmt: str = "prose") -> Atom:
    return Atom(
        line=line,
        text=text,
        kind="paragraph",
        charge="NEUTRAL",
        charge_value=0,
        modality="none",
        specificity="abstract",
        unformatted_code=tokens,
        file_path="CLAUDE.md",
        format=fmt,
    )


def _constraint_atom(line: int, text: str, fmt: str = "prose", kind: str = "paragraph") -> Atom:
    return Atom(
        line=line,
        text=text,
        kind=kind,
        charge="CONSTRAINT",
        charge_value=-1,
        modality="none",
        specificity="abstract",
        bold_tokens=check_specificity(text)[4],
        file_path="CLAUDE.md",
        format=fmt,
    )


class TestItalicWrapReadsTheParsedParagraph:
    @pytest.mark.unit
    @pytest.mark.subsys_heal
    @pytest.mark.module("src/reporails_cli/core/mapper/prose_split.py")
    @pytest.mark.parametrize(
        ("line", "sentence", "after"),
        [
            # a glob star pair inside the sentence would pair with the wrap's closing mark
            (
                "Never edit src/*.py or tests/*.py.",
                "Never edit src/*.py or tests/*.py.",
                "Never edit src/*.py or tests/*.py.",
            ),
            # a sentence inside a bold run, or holding the edge of one, is left whole
            ("**Never do x. Always do y.**", "Never do x.", "**Never do x. Always do y.**"),
            ("Never do *x. Always* do y.", "Never do *x.", "Never do *x. Always* do y."),
            # a star that is no delimiter pairs nothing
            ("Never multiply 2 * 3 here.", "Never multiply 2 * 3 here.", "*Never multiply 2 * 3 here.*"),
            ("Use `a*b`. Never push.", "Never push.", "Use `a*b`. *Never push.*"),
            # an emphasis run of another sentence is left as it is
            ("Run *fast*. Never push.", "Never push.", "Run *fast*. *Never push.*"),
        ],
    )
    def test_the_wrap_keeps_what_the_paragraph_reads(self, line: str, sentence: str, after: str) -> None:
        lines = [line + "\n"]
        fix_italic_constraints([_constraint_atom(1, sentence)], lines)
        assert lines == [after + "\n"]


def _tokenized(md: str) -> list[Atom]:
    from reporails_cli.core.mapper.parse import tokenize

    atoms = tokenize(md, RunContext().home().cache_dir)
    for a in atoms:
        a.file_path = "CLAUDE.md"
    return atoms
