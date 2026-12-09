"""The plan's scripted edits, the plan builder and the conformance check."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from reporails_cli.core.heal.conformance import check_plan
from reporails_cli.core.heal.plan import build_plan
from reporails_cli.core.heal.transforms import (
    split_or_reason,
)
from reporails_cli.core.mapper.annotate import check_specificity
from reporails_cli.core.mapper.instructions import joint_is_mark
from reporails_cli.core.mapper.parse import inline_plain_text
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.heal_plan import Edit, Plan, PlanOp, Slot
from reporails_cli.core.platform.dto.ruleset import Atom, AtomSlots

pytestmark = pytest.mark.module("src/reporails_cli/core/heal/conformance.py")


def _split_edit(op: PlanOp, atoms: Any, lines: Any) -> Edit | None:
    """The edit `split_or_reason` makes, or None when it refuses."""
    outcome = split_or_reason(op, atoms, lines)
    return outcome if isinstance(outcome, Edit) else None


F = "a.md"


def _atom(text: str, line: int = 1, charge: int = -1, fmt: str = "prose", pi: int = 0, **kw: object) -> Atom:
    named, tokens, unformatted, _, bold = check_specificity(text)[0], *check_specificity(text)[1:]
    return Atom(
        line=line,
        text=text,
        plain_text=inline_plain_text(text),
        kind="excitation",
        charge={-1: "CONSTRAINT", 0: "NEUTRAL", 1: "DIRECTIVE"}[charge],
        charge_value=charge,
        modality="direct",
        specificity=named,
        format=fmt,
        file_path=F,
        position_index=pi,
        named_tokens=tokens,
        unformatted_code=unformatted,
        bold_tokens=bold,
        **kw,  # type: ignore[arg-type]
    )


def _op(kind: str, line: int = 1, pi: int | None = None, **expect: object) -> PlanOp:
    return PlanOp("CORE:C:0058", F, line, pi, kind, dict(expect))  # type: ignore[arg-type]


def _lines(*text: str) -> list[str]:
    return [t + "\n" for t in text]


SPLIT_RULE = "*Never commit a `draft` outside `drafts/<author>/`; never reintroduce the per-team `<team>` segment.*"
SPLIT_GUIDE = "*Do not preload a fixed set or walk the whole tree — resolve only the named entries.*"
TOOL_GUIDE_LONG = (
    "Invoke `lintctl` to author or mutate any entry and to decide any schema/conformance/roadmap state \u2014 "
    "never hand-author frontmatter, never assert a `lintctl`-decidable state by inspection. `/lintctl` is the "
    "user-invocable surface for the lintctl tool; each intent maps to one command and to the per-capability "
    "workflow whose `## Steps` are authoritative (`lintctl-authoring` / `lintctl-lifecycle` / `lintctl-schema` / "
    "`lintctl-validation` / `lintctl-operational`). It is a **standalone utility skill**, outside the team list "
    '\u2014 the list\'s grain is "skills delegate to lintctl".'
)
TOOL_GUIDE_SHIM = (
    "Run `lintctl <args>` from any cwd under the workspace \u2014 the PATH shim `scripts/lintctl` walks up to the "
    "root and runs `lintctl` SOURCE via `uv run --directory <root>/lintctl`, so no cwd-relative "
    "root-path guess is needed "
    "(this closes the `root/lintctl` `os error 2` failure, where a wrong relative guess failed and the check "
    "was abandoned). The explicit `uv run --directory <root>/lintctl lintctl <args>` form still works at or near the "
    "root. *Never install `lintctl` into a project venv \u2014 run the PATH shim or `uv run --directory` (unset "
    "`VIRTUAL_ENV`); never abandon a `lintctl` command that errors on a path guess \u2014 re-run it as "
    "`lintctl <args>`.*"
)


def _pieces(*texts: str, fmt: str = "prose", predicate: bool = True, objects: bool = True, **kw: object) -> list[Atom]:
    """One atom per text, as the mapper cuts a packed sentence: each with its own predicate and object span."""
    slots = AtomSlots(predicate_span=(0, 1) if predicate else None, object_span=(1, 3) if objects else None)
    return [_atom(t, fmt=fmt, pi=i, slots=slots, **kw) for i, t in enumerate(texts)]


def _placed(atoms: list[Atom], *columns: tuple[int, int], joints: tuple[str, ...] = ()) -> list[Atom]:
    """`atoms` with the columns and joints the parse records for the line they were cut from (the values
    `tokenize` + `apply_multislot` give: an atom's words, and the source between it and the atom before)."""
    for atom, cols in zip(atoms, columns, strict=True):
        atom.source_columns = cols
    for atom, joint in zip(atoms[1:], joints, strict=True):
        atom.joint = joint
        atom.joint_mark = joint_is_mark(joint)
    return atoms


def _slot_change(atoms: list[Atom], line: str) -> str:
    plan = build_plan([_op("split")], {F: atoms}, {F: _lines(line)})
    assert plan.edits == ()
    (slot,) = plan.slots
    return slot.change


def _mapped(tmp_path: Path, text: str) -> tuple[Path, list[Atom], list[str], Any]:
    from reporails_cli.core.mapper.pipeline import map_ruleset
    from tests.fake_models import no_models

    path = tmp_path / "SKILL.md"
    path.write_text(text, encoding="utf-8")
    ruleset = map_ruleset(RunContext(), [path], models=no_models(), root=tmp_path, cache_dir=None)
    return path, list(ruleset.atoms), _lines(*text.split("\n")[:-1]), ruleset


_THEN_LINE = (
    "*Do not silently skip an entry that fails to load \u2014 name the missing key and the paths tried, "
    "then ask the maintainer; do not add a fallback path \u2014 the loader is strict.*"
)


def _split_plan() -> tuple[Plan, list[str], Atom]:
    lines = _lines("Run the tests; fix every failure.", "", "Keep notes short.")
    atoms = _placed(_pieces("Run the tests;", "fix every failure."), (0, 14), (15, 33), joints=("; ",))
    plan = build_plan([_op("split")], {F: atoms}, {F: lines})
    assert len(plan.edits) == 1
    return plan, lines, atoms[0]


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_conformance_flags_a_split_that_leaves_two_instructions_in_one_sentence() -> None:
    plan, lines, _ = _split_plan()
    new = ["Run the tests. Fix every failure.", "", "Keep notes short."]
    packed = [_atom("Run the tests and fix every failure.", charge=1)]
    found = check_plan(plan, {F: lines}, {F: new}, {F: packed})
    assert [(d.op, d.expected, d.found) for d in found] == [("split", "instr:1", "instr:2")]


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_conformance_flags_an_edit_line_not_written_as_planned_and_lets_slot_lines_change() -> None:
    plan, lines, _ = _split_plan()
    plan = Plan(plan.edits, (Slot(F, 3, None, "charge", "r", "Keep notes short.", "line"),), ())
    new = ["Run the tests, fix every failure.", "", "Keep notes brief."]
    found = check_plan(plan, {F: lines}, {F: new}, {F: []})
    assert [(d.line, d.op, d.expected) for d in found] == [(1, "split", "after")]


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_conformance_accepts_a_dedupe_whose_kept_copy_is_in_the_same_file() -> None:
    old = ["# T", "- Run `make test` first.", "- Other", "- Run `make test` first."]
    edit = Edit(F, 4, "- Run `make test` first.", None, "dedupe", "R")
    plan = Plan(edits=(edit,))
    new = ["# T", "- Run `make test` first.", "- Other"]
    assert check_plan(plan, {F: _lines(*old)}, {F: new}, {F: []}) == []
    assert [d.found for d in check_plan(plan, {F: _lines(*old)}, {F: old}, {F: []})] != []


def _hedged_pair() -> list[Atom]:
    first = _atom("Try to lint code;", charge=1, pi=0)
    first.source_columns, first.hedge_cue = (0, 17), (0, 7)
    second = _atom("perhaps run tests.", charge=1, pi=1)
    second.source_columns, second.hedge_cue = (18, 36), (18, 26)
    return [first, second]
