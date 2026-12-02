"""Unit tests for heal mechanical fixers — backtick-wrap link-context guard."""

from __future__ import annotations

import pytest

from reporails_cli.core.heal.mechanical_fixers import (
    fix_bold_on_constraints,
    fix_italic_constraints,
    fix_unformatted_code,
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


class TestBacktickWrapCoversFullRelativePath:
    """Regression: the detector's `unformatted_code` token is a path's basename
    (`\\w+.ext` stops at `/`), so wrapping only the token backticked the basename —
    `tests/unit/`test_parser.py`` — instead of the full relative path."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_plain_basename_with_no_path_prefix_unaffected(self) -> None:
        lines = ["Use pyproject.toml for config.\n"]
        atoms = [_atom(1, lines[0], ["pyproject.toml"])]

        fixes = fix_unformatted_code(atoms, lines)

        assert lines[0] == "Use `pyproject.toml` for config.\n"
        assert len(fixes) == 1


class TestBacktickWrapSkipsProseNames:
    """Regression: the code-shape and known-token heuristics catch capitalised
    product names (`JavaScript`, `DevTools`, `PyPI`) and a bare `git` used as an
    ordinary word — none of them a file, command or identifier this project
    defines — and backtick-wrap them as if they were code."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_real_code_names_still_wrap(self) -> None:
        """Do not narrow detection: a real file, path or identifier still gets
        backtick-wrapped — only the curated prose-name set is skipped."""
        lines = ["Use pyproject.toml for config.\n"]
        atoms = [_atom(1, lines[0], ["pyproject.toml"])]

        fixes = fix_unformatted_code(atoms, lines)

        assert lines[0] == "Use `pyproject.toml` for config.\n"
        assert len(fixes) == 1


class TestItalicConstraintSkipsAlreadyEmphasisedUnderscoreBold:
    """Regression: a line already bold via underscore (`__Never__ commit
    secrets.`) was nested inside a new italic wrap (`*__Never__ commit
    secrets.*`) because the guard only recognised `**star**` bold."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_plain_constraint_still_wraps(self) -> None:
        lines = ["Never skip the tests.\n"]
        atoms = [_constraint_atom(1, lines[0])]

        fixes = fix_italic_constraints(atoms, lines)

        assert lines[0] == "*Never skip the tests.*\n"
        assert len(fixes) == 1


class TestItalicConstraintWrapsTheSentence:
    """A prohibition is wrapped as its own sentence, never as the raw line: a plain
    directive next to it stays plain, and a sentence broken over two lines is one run."""

    @staticmethod
    def _heal(raw: list[str], atoms: list[Atom]) -> tuple[list[str], list]:
        lines = list(raw)
        return lines, fix_italic_constraints(atoms, lines)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_directive_before_the_prohibition_stays_outside_the_italic(self) -> None:
        raw = ["Run `uv run pytest` before every commit. Never skip the `ruff` check on generated files.\n"]
        atoms = [_constraint_atom(1, "Never skip the `ruff` check on generated files.")]

        lines, fixes = self._heal(raw, atoms)

        assert lines == ["Run `uv run pytest` before every commit. *Never skip the `ruff` check on generated files.*\n"]
        assert fixes[0].before == raw[0].rstrip()
        assert fixes[0].after == lines[0].rstrip()

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_sentence_broken_over_two_lines_is_one_italic_run(self) -> None:
        raw = ["Keep the changelog current and never\n", "rewrite published entries in `CHANGELOG.md` after release.\n"]
        atoms = [_constraint_atom(1, "and never")]

        lines, fixes = self._heal(raw, atoms)

        assert lines == [
            "*Keep the changelog current and never\n",
            "rewrite published entries in `CHANGELOG.md` after release.*\n",
        ]
        assert len(fixes) == 1
        assert fixes[0].line == 1
        assert fixes[0].before == "".join(raw).rstrip()
        assert fixes[0].after == "".join(lines).rstrip()

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_second_pass_changes_nothing(self) -> None:
        raw = [
            "Run it before every commit. Never skip the check.\n",
            "\n",
            "Keep the changelog current and never\n",
            "rewrite published entries after release.\n",
        ]
        atoms = [_constraint_atom(1, "Never skip the check."), _constraint_atom(3, "and never")]
        lines, first = self._heal(raw, atoms)
        again = list(lines)

        second = fix_italic_constraints(atoms, again)

        assert len(first) == 2
        assert second == []
        assert again == lines

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_each_prohibition_sentence_on_a_line_is_wrapped_on_its_own(self) -> None:
        raw = ["Keep it short. Never push to main. Do not force.\n"]
        atoms = [_constraint_atom(1, "Never push to main."), _constraint_atom(1, "Do not force.")]

        lines, fixes = self._heal(raw, atoms)

        assert lines == ["Keep it short. *Never push to main.* *Do not force.*\n"]
        assert len(fixes) == 1
        assert fixes[0].before == raw[0].rstrip()

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_blockquote_sentence_keeps_its_quote_marker(self) -> None:
        raw = ["> Never delete the cache\n", "> by hand.\n"]
        atoms = [_constraint_atom(1, "Never delete the cache by hand.", fmt="blockquote")]

        lines, _ = self._heal(raw, atoms)

        assert lines == ["> *Never delete the cache\n", "> by hand.*\n"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_an_abbreviation_does_not_end_the_sentence_before_the_prohibition(self) -> None:
        raw = ["Prefer small tools, e.g. `ruff` or `mypy`. Never skip the `ruff` check on generated files.\n"]
        atoms = [_constraint_atom(1, "Never skip the `ruff` check on generated files.")]

        lines, _ = self._heal(raw, atoms)

        assert lines == [
            "Prefer small tools, e.g. `ruff` or `mypy`. *Never skip the `ruff` check on generated files.*\n"
        ]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_full_stop_inside_a_code_span_is_no_boundary(self) -> None:
        raw = ["Run `ls . && echo done. now` first. Never skip the `ruff` check on generated files.\n"]
        atoms = [_constraint_atom(1, "Never skip the `ruff` check on generated files.")]

        lines, _ = self._heal(raw, atoms)

        assert lines == ["Run `ls . && echo done. now` first. *Never skip the `ruff` check on generated files.*\n"]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_an_italic_sentence_before_the_prohibition_stays_its_own_sentence(self) -> None:
        raw = ["*Keep it short.* Never skip the `ruff` check on generated files.\n"]
        atoms = [_constraint_atom(1, "Never skip the `ruff` check on generated files.")]

        lines, _ = self._heal(raw, atoms)

        assert lines == ["*Keep it short.* *Never skip the `ruff` check on generated files.*\n"]


class TestItalicConstraintSkipsUnderscoreEmphasis:
    """Underscore emphasis counts like the star forms; a `snake_case_name` is not emphasis."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.parametrize(
        "line",
        [
            "__Never__ commit secrets.",
            "_Do not skip tests._",
            "Do not skip _tests_ before release.",
            "Never commit __secrets__ to the repo.",
        ],
    )
    def test_underscore_emphasis_is_left_alone(self, line: str) -> None:
        lines = [line + "\n"]

        fixes = fix_italic_constraints([_constraint_atom(1, line)], lines)

        assert lines == [line + "\n"]
        assert fixes == []

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_snake_case_name_is_not_taken_for_emphasis(self) -> None:
        lines = ["Never rename my_snake_case_name now.\n"]

        fixes = fix_italic_constraints([_constraint_atom(1, lines[0].strip())], lines)

        assert lines == ["*Never rename my_snake_case_name now.*\n"]
        assert len(fixes) == 1


class TestCodeTokenKeepsUnderscoreCloser:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_trailing_underscore_closer_stays_outside_the_code_span(self) -> None:
        lines = ["_Do not skip tests._\n"]

        fix_unformatted_code([_atom(1, lines[0].strip(), ["tests._"])], lines)

        assert lines == ["_Do not skip `tests`._\n"]


class TestFixersReadPlacesFromTheMarkdownParse:
    """Code, links and plain paragraphs are located by the markdown parse, not by a line prefix."""

    @pytest.mark.unit
    @pytest.mark.subsys_heal
    def test_a_prose_constraint_below_a_fence_is_still_wrapped(self) -> None:
        lines = ["~~~~\n", "code\n", "~~~~\n", "\n", "Never skip the tests.\n"]

        assert len(fix_italic_constraints([_constraint_atom(5, lines[4])], lines)) == 1
        assert lines[4] == "*Never skip the tests.*\n"

    @pytest.mark.unit
    @pytest.mark.subsys_heal
    def test_a_full_stop_inside_a_double_backtick_span_is_not_a_sentence_end(self) -> None:
        lines = ["Never run ``a. b`` in prod.\n"]

        assert len(fix_italic_constraints([_constraint_atom(1, lines[0])], lines)) == 1
        assert lines[0] == "*Never run ``a. b`` in prod.*\n"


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
    def test_bold_in_a_fenced_line_is_not_emphasis(self) -> None:
        lines = ["```", "- Do not push **now**", "```"]
        assert self._run(*lines) == lines


class TestItalicWrapSkipsAQuotesMarkers:
    @pytest.mark.unit
    @pytest.mark.subsys_heal
    @pytest.mark.parametrize("marker", ["> ", ">   ", ">\t", "> > "])
    def test_wrap_opens_after_the_quote_markers(self, marker: str) -> None:
        lines = [f"{marker}Never commit secrets,\n", f"{marker}and do not push to main.\n"]
        fixes = fix_italic_constraints([_constraint_atom(1, "Never commit secrets, and do not push to main.")], lines)
        assert len(fixes) == 1
        assert lines == [f"{marker}*Never commit secrets,\n", f"{marker}and do not push to main.*\n"]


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
