"""Word-level preservation checks decided from what the mapper reads: a hedge made direct is listed
and passes; a hedge turned into an absolute, a restriction with no condition word, a dropped
condition and a padded rewrite fail.

The atoms are real `Atom`s carrying the modality, condition flag and plain text the mapper gives
them, so the decisions are shown without the model; `tests/integration/test_preservation_wording.py`
runs the same rewrites through it.
"""

from __future__ import annotations

from typing import Any

import pytest

from reporails_cli.core.heal.preservation import compare, take_snapshot
from reporails_cli.core.heal.preservation.snapshot import is_hedge_fragment
from reporails_cli.core.mapper.asides import aside_spans
from reporails_cli.core.mapper.classify import restrictor_clause
from reporails_cli.core.mapper.classify_lexicon import CONDITION_OPENERS, SCOPE_PHRASE_PREPOSITIONS, words_of
from reporails_cli.core.platform.dto.ruleset import Atom, AtomSlots, RulesetMap

_FILE = "/proj/CLAUDE.md"


def _atom(
    line: int,
    text: str,
    charge_value: int,
    modality: str,
    *,
    cond: bool = False,
    named: tuple[str, ...] = (),
    fmt: str = "prose",
) -> Atom:
    charge = {1: "DIRECTIVE", -1: "CONSTRAINT", 0: "NEUTRAL"}[charge_value]
    # What the mapper reads: a predicate and an object on a clause with words after its verb, none on a
    # lead-in (`Consider`, `You should`).
    words = len(text.split())
    slots = AtomSlots(predicate_span=(0, 1), object_span=(1, words)) if words > 2 or charge_value < 0 else None
    opener = next((i for i, w in enumerate(words_of(text)) if cond and w in CONDITION_OPENERS), None)
    if slots is not None and opener is not None:
        # A fronted condition ends at its comma; one that follows the clause runs to the end.
        end = next((i + 1 for i, w in enumerate(text.split()) if w.endswith(",")), words) if opener == 0 else words
        slots = AtomSlots(predicate_span=(0, 1), object_span=(1, opener), scope_span=(opener, end))
    asides = aside_spans(text.replace("`", ""), named)
    place = next((i for i, w in enumerate(words_of(text)[:words]) if i > 1 and w in SCOPE_PHRASE_PREPOSITIONS), None)
    plain = slots is not None and slots.scope_span is None and "," not in text
    plain = plain and restrictor_clause(text, named, asides) is None
    if plain and place is not None and "`" not in text.split()[place]:
        # What the mapper reads: a place, time or target phrase after the object is the atom's scope.
        slots = AtomSlots(predicate_span=(0, 1), object_span=(1, place), scope_span=(place, words))
    if asides:
        slots = (slots or AtomSlots()).model_copy(update={"aside_spans": asides})
    return Atom(
        slots=slots,
        line=line,
        text=text,
        kind="excitation",
        charge=charge,
        charge_value=charge_value,
        modality=modality,
        specificity="named" if named else "abstract",
        # The mapper reads a restricting word's phrase (`only on main`) as a condition on a charged atom.
        scope_conditional=cond or (charge_value != 0 and restrictor_clause(text, named, asides) is not None),
        format=fmt,
        named_tokens=list(named),
        plain_text=text.replace("`", ""),
        file_path=_FILE,
        position_index=line,
    )


def _map(*atoms: Atom) -> RulesetMap:
    return RulesetMap(schema_version="t", embedding_model="t", generated_at="t", files=(), atoms=atoms)


def _verdict(old: list[Atom], new: list[Atom], before: str, after: str) -> dict[str, Any]:
    snap = take_snapshot(_FILE, before, _map(*old), 5.0)
    return compare(snap, _map(*new), after, 5.0)


def _one(old: Atom, new: Atom) -> dict[str, Any]:
    return _verdict([old], [new], f"# A\n\n{old.text}\n", f"# A\n\n{new.text}\n")


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_lead_in_hedge_alone_is_a_fragment_not_an_instruction() -> None:
    assert is_hedge_fragment(_atom(3, "Consider", 1, "hedged"))
    assert is_hedge_fragment(_atom(3, "You should", 1, "hedged"))
    assert not is_hedge_fragment(_atom(3, "Consider running `ruff`.", 1, "hedged"))
    assert not is_hedge_fragment(_atom(3, "You should not", -1, "hedged"))
    assert not is_hedge_fragment(_atom(3, "Never", -1, "absolute"))


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_slotless_hedged_instruction_is_no_fragment_while_a_slotless_cue_alone_is() -> None:
    whole = _atom(3, "You should run the linter before pushing", 1, "hedged").model_copy(update={"slots": None})
    assert not is_hedge_fragment(whole)
    assert is_hedge_fragment(_atom(3, "You should", 1, "hedged").model_copy(update={"slots": None}))


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_hedged_line_the_mapper_read_as_prose_is_listed_when_the_rewrite_states_it_directly() -> None:
    old = _atom(3, "You might want to run the linter before a commit.", 0, "hedged")
    new = _atom(3, "Run the linter before a commit.", 1, "imperative")
    result = _verdict([old], [new], f"# A\n\n{old.text}\n", f"# A\n\n{new.text}\n")
    assert [e["new_text"] for e in result["made_direct"]] == [new.text]
