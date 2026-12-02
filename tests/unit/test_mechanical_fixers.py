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
    def test_basename_token_wraps_the_full_relative_path(self) -> None:
        lines = ["Run tests/unit/test_parser.py to check the parser.\n"]
        atoms = [_atom(1, lines[0], ["test_parser.py"])]

        fixes = fix_unformatted_code(atoms, lines)

        assert lines[0] == "Run `tests/unit/test_parser.py` to check the parser.\n"
        assert len(fixes) == 1


class TestBacktickWrapHandlesTildeAndUrls:
    """Regression: the leftward path-run extension stopped at `~`, so
    `Edit ~/.claude/settings.json` became `Edit ~`/.claude/settings.json``, and a
    bare URL (`https://host/x.py`) got `https:` plus a backticked `//host/x.py`
    span — wrapping part of a URL breaks it instead of formatting it."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_tilde_path_wrapped_whole(self) -> None:
        lines = ["Edit ~/.claude/settings.json by hand.\n"]
        atoms = [_atom(1, lines[0], ["settings.json"])]

        fixes = fix_unformatted_code(atoms, lines)

        assert lines[0] == "Edit `~/.claude/settings.json` by hand.\n"
        assert len(fixes) == 1

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_tilde_path_idempotent_apply_twice(self) -> None:
        lines = ["Edit ~/.claude/settings.json by hand.\n"]
        atoms = [_atom(1, lines[0], ["settings.json"])]

        fix_unformatted_code(atoms, lines)
        second_fixes = fix_unformatted_code(atoms, lines)

        assert lines[0] == "Edit `~/.claude/settings.json` by hand.\n"
        assert second_fixes == []


class TestBacktickWrapLeavesImportReferencesAlone:
    """Regression: wrapping an `@path` reference in backticks hides it from
    `extract_imports` (it strips inline code spans before scanning), so a broken
    import's `CORE:S:0024` finding silently disappears once heal "fixes" it."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_plain_path_next_to_an_import_still_wraps(self) -> None:
        """Regression guard: the import-span skip must not swallow an unrelated
        code token elsewhere on the same line."""
        lines = ["See @docs/setup.md, then edit pyproject.toml.\n"]
        atoms = [_atom(1, lines[0], ["setup.md", "pyproject.toml"])]

        fixes = fix_unformatted_code(atoms, lines)

        assert lines[0] == "See @docs/setup.md, then edit `pyproject.toml`.\n"
        assert len(fixes) == 1


class TestItalicConstraintSkipsAlreadyEmphasisedUnderscoreBold:
    """Regression: a line already bold via underscore (`__Never__ commit
    secrets.`) was nested inside a new italic wrap (`*__Never__ commit
    secrets.*`) because the guard only recognised `**star**` bold."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_underscore_bold_left_unwrapped(self) -> None:
        lines = ["__Never__ commit secrets.\n"]
        atoms = [_constraint_atom(1, lines[0])]

        fixes = fix_italic_constraints(atoms, lines)

        assert lines[0] == "__Never__ commit secrets.\n"
        assert fixes == []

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
    @pytest.mark.parametrize(
        "raw",
        [
            ["*Do not pad. Do not repeat.*\n"],  # one emphasis run across two sentences
            ["Keep it short. *Never pad.*\n"],
        ],
    )
    def test_unclear_sentence_boundary_is_left_as_written(self, raw: list[str]) -> None:
        atoms = [_constraint_atom(1, "Never skip it." if "skip" in raw[0] else "Do not repeat.")]

        lines, fixes = self._heal(raw, atoms)

        assert lines == raw
        assert fixes == []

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


class TestBoldToItalicLeavesLabelsAlone:
    """A bold label stays bold whether its colon sits inside or after the bold."""

    @staticmethod
    def _run(line: str) -> tuple[str, int]:
        lines = [line]
        fixes = fix_bold_on_constraints([_constraint_atom(1, line)], lines)
        return lines[0], len(fixes)

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_non_label_bold_still_becomes_italic(self) -> None:
        text, count = self._run("Do not commit the **vault** file.\n")
        assert text == "Do not commit the *vault* file.\n"
        assert count == 1

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_label_and_second_bold_term_changes_only_the_second(self) -> None:
        text, count = self._run("**Reason:** do not commit the **vault** file.\n")
        assert text == "**Reason:** do not commit the *vault* file.\n"
        assert count == 1


class TestFixersReadPlacesFromTheMarkdownParse:
    """Code, links and plain paragraphs are located by the markdown parse, not by a line prefix."""

    @pytest.mark.unit
    @pytest.mark.subsys_heal
    def test_a_token_inside_a_longer_code_span_is_not_wrapped_again(self) -> None:
        lines = ["Use `run build.sh now` then build.sh again.\n"]

        fixes = fix_unformatted_code([_atom(1, lines[0], ["build.sh"])], lines)

        assert len(fixes) == 1
        assert lines[0] == "Use `run build.sh now` then `build.sh` again.\n"

    @pytest.mark.unit
    @pytest.mark.subsys_heal
    def test_a_token_in_the_label_of_a_reference_link_is_left_alone(self) -> None:
        lines = ["See [the build.sh guide][guide] now.\n", "\n", "[guide]: https://example.com/guide\n"]
        original = list(lines)

        assert fix_unformatted_code([_atom(1, lines[0], ["build.sh"])], lines) == []
        assert lines == original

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
    def test_part_of_a_list_line_still_becomes_italic(self) -> None:
        assert self._run("- Do not push **now**") == ["- Do not push *now*"]


class TestItalicWrapSkipsAQuotesMarkers:
    @pytest.mark.unit
    @pytest.mark.subsys_heal
    @pytest.mark.parametrize("marker", ["> ", ">   ", ">\t", "> > "])
    def test_wrap_opens_after_the_quote_markers(self, marker: str) -> None:
        lines = [f"{marker}Never commit secrets,\n", f"{marker}and do not push to main.\n"]
        fixes = fix_italic_constraints([_constraint_atom(1, "Never commit secrets, and do not push to main.")], lines)
        assert len(fixes) == 1
        assert lines == [f"{marker}*Never commit secrets,\n", f"{marker}and do not push to main.*\n"]


class TestBoldToItalicChangesTheRunsTheAtomNames:
    """The bold fix rewrites the bold runs of the markdown parse that the atom's `bold_tokens` name."""

    @staticmethod
    def _run(line: str) -> str:
        lines = [line + "\n"]
        fix_bold_on_constraints([_constraint_atom(1, line)], lines)
        return lines[0].rstrip("\n")

    @pytest.mark.unit
    @pytest.mark.subsys_heal
    @pytest.mark.parametrize(
        ("line", "after"),
        [
            (
                "Never pass `**kwargs` and `**opts` through the helper.",
                "Never pass `**kwargs` and `**opts` through the helper.",
            ),
            ("Never edit [**z**](http://a.b/**z**) and **y**.", "Never edit [*z*](http://a.b/**z**) and *y*."),
            ("Never write `**x**` and then **x** again.", "Never write `**x**` and then *x* again."),
            ("Never touch the __database__ directly.", "Never touch the *database* directly."),
            ("Never wrap ***both*** here.", "Never wrap ***both*** here."),
        ],
    )
    def test_code_and_link_targets_are_never_rewritten_and_a_second_run_changes_nothing(
        self, line: str, after: str
    ) -> None:
        once = self._run(line)
        assert once == after
        assert self._run(once) == once

    @pytest.mark.unit
    @pytest.mark.subsys_heal
    def test_a_run_another_fixer_put_backticks_in_still_changes(self) -> None:
        line = "**Skills do not load `CLAUDE.md` files.** Others do."
        atom = _constraint_atom(1, "**Skills do not load CLAUDE.md files.** Others do.")
        lines = [line + "\n"]
        fix_bold_on_constraints([atom], lines)
        assert lines[0] == "*Skills do not load `CLAUDE.md` files.* Others do.\n"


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


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_the_format_fixer_reads_the_file_once_however_many_tokens_it_wraps(monkeypatch: pytest.MonkeyPatch) -> None:
    from reporails_cli.core.heal import mechanical_fixers as mf

    md = "\n".join(
        f"Edit src/app/main{i}.py and run_checks{i}() before you start working on the parser.\n" for i in range(12)
    )
    calls: list[int] = []
    real = mf.line_spans
    monkeypatch.setattr(mf, "line_spans", lambda content: calls.append(1) or real(content))
    lines = md.splitlines(keepends=True)
    fixes = fix_unformatted_code(_tokenized(md), lines)
    assert len(fixes) >= 12
    assert len(calls) == 1


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_the_bold_fixer_reads_the_file_once(monkeypatch: pytest.MonkeyPatch) -> None:
    from reporails_cli.core.heal import mechanical_fixers as mf

    texts = [f"Never log **the token{i}** or **the secret{i}** here" for i in range(8)]
    lines = [t + "\n" for t in texts]
    calls: list[int] = []
    real = mf.line_spans
    monkeypatch.setattr(mf, "line_spans", lambda content: calls.append(1) or real(content))
    fixes = fix_bold_on_constraints([_constraint_atom(n + 1, t) for n, t in enumerate(texts)], lines)
    assert len(fixes) == 8
    assert lines[3] == "Never log *the token3* or *the secret3* here\n"
    assert len(calls) == 1


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_a_token_inside_an_inline_html_attribute_is_left_alone_and_a_second_heal_changes_nothing() -> None:
    md = 'Show <img src="logo.png"> and edit logo.png before you start working on the parser.\n'
    lines = md.splitlines(keepends=True)
    fix_unformatted_code(_tokenized(md), lines)
    healed = "".join(lines)
    assert '<img src="logo.png">' in healed
    assert "`logo.png`" in healed  # the occurrence in prose is still wrapped
    again = healed.splitlines(keepends=True)
    assert fix_unformatted_code(_tokenized(healed), again) == []
    assert "".join(again) == healed


@pytest.mark.unit
@pytest.mark.subsys_heal
@pytest.mark.parametrize(
    ("line", "token", "expected"),
    [
        ("See `src`/main.py now\n", "main.py", "See `src`/`main.py` now\n"),
        ("Run `c`~/x_y now.\n", "x_y", "Run `c`~/`x_y` now.\n"),
    ],
)
def test_a_wrap_never_starts_touching_a_backtick(line: str, token: str, expected: str) -> None:
    from reporails_cli.core.mapper.structure import line_spans

    lines = [line]
    fix_unformatted_code([_atom(1, line, [token])], lines)
    assert lines == [expected]
    assert line_spans("".join(lines)) == line_spans(expected)


@pytest.mark.unit
@pytest.mark.subsys_heal
@pytest.mark.parametrize(
    "line",
    [
        "See `src`/main.py now and run `c`~/x_y_z today.\n",
        "Edit `a`/b.py and `c`/d.py then `e`~/f_g next to **x**y_z.\n",
        "Read `a`**b.py** and a/b_c.py after `e`/h.py.\n",
    ],
)
def test_the_wrap_bookkeeping_agrees_with_a_fresh_parse(line: str) -> None:
    from reporails_cli.core.mapper.structure import line_spans

    lines = [line]
    tokens = [t for t in ("main.py", "x_y_z", "b.py", "d.py", "f_g", "b_c.py", "h.py") if t in line]
    fix_unformatted_code([_atom(1, line, tokens)], lines)
    assert line_spans("".join(lines)) == line_spans(lines[0])
