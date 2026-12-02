"""The plan's scripted edits, the plan builder and the conformance check."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from reporails_cli.core.heal.conformance import check_plan
from reporails_cli.core.heal.plan import apply_edits, build_plan
from reporails_cli.core.heal.transforms import (
    code,
    italic,
    split_or_reason,
    unbold,
)
from reporails_cli.core.mapper.annotate import check_specificity
from reporails_cli.core.mapper.instructions import joint_is_mark
from reporails_cli.core.mapper.parse import inline_plain_text
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.heal_plan import Edit, Plan, PlanOp, Slot
from reporails_cli.core.platform.dto.ruleset import Atom, AtomSlots
from tests.fake_models import no_models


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


SPLIT_1 = "*Never file a `note` outside `notes/<team>/`; never reintroduce the per-repo `<repo>` segment.*"
SPLIT_2 = "*Do not preload a fixed trinity or walk the whole corpus — resolve only the named entries.*"
TASKCTL_19 = (
    "Invoke `taskctl` to author or mutate any entry and to decide any schema/conformance/roadmap state \u2014 "
    "never hand-author frontmatter, never assert a `taskctl`-decidable state by inspection. `/taskctl` is the "
    "user-invocable surface for the taskctl tool; each intent maps to one command and to the per-capability "
    "workflow whose `## Steps` are authoritative (`taskctl-authoring` / `taskctl-lifecycle` / `taskctl-schema` / "
    "`taskctl-validation` / `taskctl-operational`). It is a **standalone utility skill**, outside the v2 team-roster "
    '\u2014 the roster\'s grain is "skills delegate to taskctl".'
)
TASKCTL_21 = (
    "Run `taskctl <args>` from any cwd under the umbrella \u2014 the PATH shim `scripts/taskctl` walks up to the "
    "root and runs `taskctl` SOURCE via `uv run --directory <root>/taskctl`, so no cwd-relative "
    "root-path guess is needed "
    "(this closes the `root/taskctl` `os error 2` FM, where a wrong relative guess failed and the grounding check "
    "was abandoned). The explicit `uv run --directory <root>/taskctl taskctl <args>` form still works at or near the "
    "root. *Never install `taskctl` into a team venv \u2014 run the PATH shim or `uv run --directory` (unset "
    "`VIRTUAL_ENV`); never abandon a `taskctl` command that errors on a path guess \u2014 re-run it as "
    "`taskctl <args>`.*"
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


@pytest.mark.integration
@pytest.mark.subsys_heal
@pytest.mark.requires_model
@pytest.mark.parametrize(
    ("line", "change"),
    [
        (
            "Seed that data into a cross-team review before opinions form, and read a failing check as a broken "
            "tool to fix per `check-guide` and `review-guide`.",
            "",
        ),
        (
            "Brief each reviewer to `/load` its notes, read the source completely, then apply its bar to the source.",
            "split-keep-sequence",
        ),
    ],
)
def test_a_refused_real_split_names_only_the_change_that_fits(tmp_path: Path, line: str, change: str) -> None:
    _, atoms, lines, _ = _mapped(tmp_path, f"# Notes\n\n{line}\n")
    name = atoms[0].file_path
    plan = build_plan([PlanOp("CORE:C:0058", name, 3, None, "split", {})], {name: atoms}, {name: lines})
    assert plan.edits == ()
    assert [s.change for s in plan.slots] == [change]


def _mapped(tmp_path: Path, text: str) -> tuple[Path, list[Atom], list[str], Any]:
    from reporails_cli.core.mapper.pipeline import map_ruleset
    from tests.fake_models import no_models

    path = tmp_path / "SKILL.md"
    path.write_text(text, encoding="utf-8")
    ruleset = map_ruleset(RunContext(), [path], models=no_models(), root=tmp_path, cache_dir=None)
    return path, list(ruleset.atoms), _lines(*text.split("\n")[:-1]), ruleset


@pytest.mark.integration
@pytest.mark.subsys_heal
@pytest.mark.requires_model
@pytest.mark.parametrize(
    ("line", "lead", "after"),
    [
        (
            TASKCTL_19,
            "Invoke `taskctl`",
            "Invoke `taskctl` to author or mutate any entry and to decide any schema/conformance/roadmap state. "
            "Never hand-author frontmatter. Never assert a `taskctl`-decidable state by inspection. ",
        ),
        (
            TASKCTL_21,
            "*Never install",
            "*Never install `taskctl` into a team venv.* *Run the PATH shim or `uv run --directory` (unset "
            "`VIRTUAL_ENV`).* *Never abandon a `taskctl` command that errors on a path guess \u2014 re-run it as "
            "`taskctl <args>`.*",
        ),
    ],
)
def test_split_cuts_a_real_packed_line_at_its_atoms_and_keeps_every_instruction(
    tmp_path: Path, line: str, lead: str, after: str
) -> None:
    from reporails_cli.core.heal.preservation import compare, take_snapshot

    text = f"# Taskctl\n\n{line}\n"
    path, atoms, lines, ruleset = _mapped(tmp_path, text)
    pi = next(a.position_index for a in atoms if a.line == 3 and a.text.startswith(lead))
    name = atoms[0].file_path
    plan = build_plan([PlanOp("CORE:C:0058", name, 3, pi, "split", {})], {name: atoms}, {name: lines})
    assert [(e.line, e.op) for e in plan.edits] == [(3, "split")]
    assert after in plan.edits[0].after
    new_text = "".join(apply_edits(lines, plan.edits)[0][i] + "\n" for i in range(len(lines)))
    snap = take_snapshot(str(path), text, ruleset, 5.0)
    path.write_text(new_text, encoding="utf-8")
    _, new_atoms, new_lines, new_map = _mapped(tmp_path, new_text)
    assert check_plan(plan, {name: lines}, {name: new_lines}, {name: new_atoms}) == []
    assert compare(snap, new_map, new_text, 5.0)["ok"] is True


@pytest.mark.integration
@pytest.mark.subsys_heal
@pytest.mark.requires_model
def test_a_refused_split_of_a_real_line_names_the_object_to_repeat(tmp_path: Path) -> None:
    _, atoms, lines, _ = _mapped(tmp_path, "# Loader\n\nRead the config file first; restart afterwards.\n")
    name = atoms[0].file_path
    plan = build_plan([PlanOp("CORE:C:0058", name, 3, None, "split", {})], {name: atoms}, {name: lines})
    assert plan.edits == ()
    assert [s.change for s in plan.slots] == ["split-repeat:the config file first"]


_THEN_LINE = (
    "*Do not silently skip an entry that fails to load \u2014 name the missing key and the paths tried, "
    "then ask the maintainer; do not add a fallback path \u2014 the loader is strict.*"
)


@pytest.mark.integration
@pytest.mark.subsys_heal
@pytest.mark.requires_model
@pytest.mark.parametrize("line", [_THEN_LINE, "Run the tests, then fix every failure."])
def test_split_keeps_a_real_then_step_with_the_step_before_it(tmp_path: Path, line: str) -> None:
    _, atoms, lines, _ = _mapped(tmp_path, f"# Loader\n\n{line}\n")
    name = atoms[0].file_path
    plan = build_plan([PlanOp("CORE:C:0058", name, 3, None, "split", {})], {name: atoms}, {name: lines})
    assert plan.edits == ()
    assert [(s.line, s.op) for s in plan.slots] == [(3, "split")]


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_unbold_turns_a_bold_term_of_a_constraint_into_italic() -> None:
    line = "The mirror view is the **inverse** of this surface and must not be edited."
    edit = unbold(_op("unbold"), [_atom(line)], _lines(line))
    assert edit is not None
    assert edit.after == "The mirror view is the *inverse* of this surface and must not be edited."
    directive = unbold(_op("unbold"), [_atom(line, charge=1)], _lines(line))
    assert directive is not None and directive.after == edit.after


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_italic_and_code_run_the_existing_fixers_on_the_one_atom() -> None:
    line = "Never push to main."
    edit = italic(_op("italic"), [_atom(line)], _lines(line))
    assert edit is not None
    assert edit.after == "*Never push to main.*"
    raw = "Open settings.json and edit it."
    edit = code(_op("code"), [_atom(raw, charge=1)], _lines(raw))
    assert edit is not None
    assert edit.after == "Open `settings.json` and edit it."


def _split_plan() -> tuple[Plan, list[str], Atom]:
    lines = _lines("Run the tests; fix every failure.", "", "Keep notes short.")
    atoms = _placed(_pieces("Run the tests;", "fix every failure."), (0, 14), (15, 33), joints=("; ",))
    plan = build_plan([_op("split")], {F: atoms}, {F: lines})
    assert len(plan.edits) == 1
    return plan, lines, atoms[0]


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_conformance_accepts_a_file_rewritten_as_planned() -> None:
    plan, lines, _ = _split_plan()
    new = ["Run the tests. Fix every failure.", "", "Keep notes short."]
    atoms = [_atom("Run the tests."), _atom("Fix every failure.")]
    assert check_plan(plan, {F: lines}, {F: new}, {F: atoms}) == []


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_conformance_flags_an_edit_that_changes_an_extra_line() -> None:
    plan, lines, _ = _split_plan()
    new = ["Run the tests. Fix every failure.", "", "Keep notes brief."]
    found = check_plan(plan, {F: lines}, {F: new}, {F: [_atom("Run the tests.")]})
    assert [(d.line, d.op, d.expected, d.found) for d in found] == [(3, "outside", "same", "changed")]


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
def test_conformance_holds_line_shifts_from_a_move_and_a_dedupe() -> None:
    lines = _lines("- Run `pytest` first.", "- Always run `pytest` before commit.", "- Run `ruff` too.", "- Tag it.")
    atoms = [_atom(t[2:].strip(), line=n, charge=1, fmt="list", list_depth=1) for n, t in enumerate(lines, 1)]
    ops = [_op("dedupe", 2, keep=[F, 1]), _op("move", 4, after=[F, 1, 0])]
    plan = build_plan(ops, {F: atoms}, {F: lines}, partner_atoms={(F, 1): atoms[0]})
    assert [e.op for e in plan.edits] == ["dedupe", "move"]
    new = ["- Run `pytest` first.", "- Tag it.", "- Run `ruff` too."]
    assert check_plan(plan, {F: lines}, {F: new}, {F: atoms}) == []
    wrong = ["- Run `pytest` first.", "- Run `ruff` too.", "- Tag it."]
    assert [d.op for d in check_plan(plan, {F: lines}, {F: wrong}, {F: atoms})] != []


@pytest.mark.integration
@pytest.mark.subsys_heal
@pytest.mark.requires_model
def test_mapped_text_is_split_negated_and_conforms(tmp_path: Path) -> None:
    from reporails_cli.core.mapper.pipeline import map_ruleset

    path = tmp_path / "CLAUDE.md"
    text = f"# Rules\n\n{SPLIT_1}\n\n{SPLIT_2}\n\n*Never bypass `reviewer` on cross-release work.*\n"
    path.write_text(text, encoding="utf-8")
    atoms = list(map_ruleset(RunContext(), [path], models=no_models()).atoms)
    name = atoms[0].file_path
    lines = _lines(*text.split("\n")[:-1])
    ops = [_op("split", 3), _op("split", 5), _op("negation-form", 7)]
    plan = build_plan([PlanOp(o.rule, name, o.line, o.pi, o.op, o.expect) for o in ops], {name: atoms}, {name: lines})
    assert [(e.line, e.op) for e in plan.edits] == [(3, "split"), (5, "split"), (7, "negation-form")]
    new_text = "".join(apply_edits(lines, plan.edits)[0][i] + "\n" for i in range(len(lines)))
    path.write_text(new_text, encoding="utf-8")
    new_atoms = list(map_ruleset(RunContext(), [path], models=no_models()).atoms)
    assert check_plan(plan, {name: lines}, {name: new_text.split("\n")[:-1]}, {name: new_atoms}) == []


@pytest.mark.unit
@pytest.mark.subsys_heal
def test_conformance_accepts_an_italic_fix_on_an_instruction_over_two_lines() -> None:
    lines = _lines("Never commit secrets to the", "repository.")
    edit = Edit(
        F, 1, "Never commit secrets to the\nrepository.", "*Never commit secrets to the\nrepository.*", "italic", "R"
    )
    new = ["*Never commit secrets to the", "repository.*"]
    assert check_plan(Plan(edits=(edit,)), {F: lines}, {F: new}, {F: []}) == []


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
