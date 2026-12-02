"""Hedge phrases (`where possible`, `It's best (not) to`) and noun-initial declaratives.

- An instruction carrying `where possible`, `if possible`, `when possible` or `whenever possible`
  reads hedged; `as soon as possible` is urgency and does not.
- `It's best to <verb> …` is a hedged directive, `It's best not to <verb> …` a hedged constraint.
- A line that opens with a word that can also be a verb but starts the subject of a later verb
  (`Build artifacts live under dist/`) is a statement, not an instruction.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.mapper.classify_phases import starts_noun_subject
from reporails_cli.core.mapper.instructions import instruction_starts
from reporails_cli.core.platform.dto.ruleset import Atom


def _atom(text: str, cv: int, modality: str = "imperative") -> Atom:
    charge = {-1: "CONSTRAINT", 0: "NEUTRAL", 1: "DIRECTIVE"}[cv]
    return Atom(
        line=1,
        text=text,
        kind="excitation",
        charge=charge,
        charge_value=cv,
        modality=modality if cv else "none",
        specificity="abstract",
        plain_text=text,
        format="prose",
    )


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.parametrize(
    "text",
    [
        "Run the tests, then set NODE_ENV to production.",
        "Install deps and set CI=1.",
    ],
)
def test_a_packed_sentence_with_set_still_counts_two_instructions(text: str) -> None:
    assert len(instruction_starts(text)) == 2


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.parametrize(
    "text",
    [
        "Fix flaky tests you can reproduce",
        "Test changes you can reproduce locally",
        "Remove whatever is unused",
        "Test what you changed",
        "Fix how it works",
    ],
)
def test_a_pronoun_or_wh_word_after_the_opening_verb_ends_the_subject(text: str) -> None:
    assert starts_noun_subject(text) is False
