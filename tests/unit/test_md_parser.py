"""The code spans and links of one inline text are read from the markdown parse, in one place."""

import pytest

from reporails_cli.core.mapper.annotate import check_specificity
from reporails_cli.core.mapper.charge_floors import _is_structural
from reporails_cli.core.mapper.md_parser import (
    emphasis_runs,
)
from reporails_cli.core.platform.dto.ruleset import Atom


def _neutral(text: str) -> Atom:
    return Atom(
        line=1, text=text, kind="excitation", charge="NEUTRAL", charge_value=0, modality="none", specificity="abstract"
    )


class TestSitesReadTheParse:
    @pytest.mark.unit
    @pytest.mark.subsys_map
    def test_named_tokens_read_a_double_backtick_span(self):
        spec, named, *_ = check_specificity("Run ``a`b`` and `c` now")
        assert (spec, named) == ("named", ["a`b", "c"])

    @pytest.mark.unit
    @pytest.mark.subsys_map
    def test_escaped_backticks_name_nothing(self):
        assert check_specificity(r"Run \`pytest\` now")[1] == []


def _runs(text: str) -> list[tuple[str, str, bool]]:
    """Each emphasis run of `text` as (its source, what it wraps, whether it is bold)."""
    return [(text[r.start : r.end], text[r.content_start : r.content_end], r.strong) for r in emphasis_runs(text)]


class TestLeadingBoldRun:
    """The bold run a text opens with is read from the parse, and each reader decides what follows it."""

    @pytest.mark.unit
    @pytest.mark.subsys_map
    def test_a_bold_definition_label_fronts_a_body_unless_it_is_a_command_verb(self):
        assert _is_structural("**notes.md** - the project notes") is True
        assert _is_structural("**Term**: the project notes") is True
        assert _is_structural("**Two words**: the project notes") is False
        assert _is_structural("**Run**: the project notes") is False
        assert _is_structural("**Term** \u2014 always run the tests") is False
