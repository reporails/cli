"""Unit tests for heal mechanical fixers — backtick-wrap link-context guard."""

from __future__ import annotations

import pytest

from reporails_cli.core.heal.mechanical_fixers import (
    fix_bold_on_constraints,
    fix_italic_constraints,
)
from reporails_cli.core.mapper.annotate import check_specificity
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.ruleset import Atom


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


class TestItalicConstraintWrapsTheSentence:
    """A prohibition is wrapped as its own sentence, never as the raw line: a plain
    directive next to it stays plain, and a sentence broken over two lines is one run."""

    @staticmethod
    def _heal(raw: list[str], atoms: list[Atom]) -> tuple[list[str], list]:
        lines = list(raw)
        return lines, fix_italic_constraints(atoms, lines)


class TestBoldToItalicLeavesLabelsAlone:
    """A bold label stays bold whether its colon sits inside or after the bold."""

    @staticmethod
    def _run(line: str) -> tuple[str, int]:
        lines = [line]
        fixes = fix_bold_on_constraints([_constraint_atom(1, line)], lines)
        return lines[0], len(fixes)


class TestBoldLineWholeAfterItsContainerMarkers:
    """A line that is bold from end to end is left alone wherever its text starts: after a quote's
    `>`, a list marker of any kind or a quote inside a list item. A line outside inline text (a fence)
    has no emphasis to change."""

    @staticmethod
    def _run(*lines: str) -> list[str]:
        out = [line + "\n" for line in lines]
        atoms = [_constraint_atom(n + 1, line) for n, line in enumerate(lines)]
        fix_bold_on_constraints(atoms, out)
        return [line.rstrip("\n") for line in out]

    @pytest.mark.unit
    @pytest.mark.subsys_heal
    def test_part_of_a_list_line_still_becomes_italic(self) -> None:
        assert self._run("- Do not push **now**") == ["- Do not push *now*"]


class TestBoldToItalicChangesTheRunsTheAtomNames:
    """The bold fix rewrites the bold runs of the markdown parse that the atom's `bold_tokens` name."""

    @staticmethod
    def _run(line: str) -> str:
        lines = [line + "\n"]
        fix_bold_on_constraints([_constraint_atom(1, line)], lines)
        return lines[0].rstrip("\n")


class TestItalicWrapReadsTheParsedParagraph:
    @pytest.mark.unit
    @pytest.mark.subsys_heal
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
