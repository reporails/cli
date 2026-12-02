"""The preservation check: a rewrite is judged whole, against its snapshot.

Each unit test builds a snapshot and a "new" map/text directly from synthetic content shaped
like a real rewrite's damage (never copied from a real project), pinning
the matching thresholds `preservation/match.py` chose. A block of integration-marked tests runs the
same `compare()` against the real mapper, so the synthetic-atom tests are not the only coverage.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from reporails_cli.core.heal.preservation import compare, take_snapshot
from reporails_cli.core.heal.preservation import match as preservation_match
from reporails_cli.core.heal.preservation import named as preservation_named
from reporails_cli.core.heal.preservation import structure as preservation_structure
from reporails_cli.core.heal.preservation.snapshot import make_snapshot
from reporails_cli.core.mapper.asides import aside_spans
from reporails_cli.core.mapper.classify_lexicon import CONDITION_OPENERS
from reporails_cli.core.mapper.negative_headings import is_negative_heading
from reporails_cli.core.mapper.structure import read_structure
from reporails_cli.core.platform.adapters.project_environment import LocalProjectEnvironment
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.heal import Snapshot, SnapshotAtom
from reporails_cli.core.platform.dto.ruleset import AtomSlots
from reporails_cli.interfaces.mcp import snapshots
from tests.fake_ruleset_map import fake_map

_FILE = "/proj/.claude/agents/reviewer.md"


def _with_asides(slots: AtomSlots | None, text: str, named: tuple[str, ...]) -> AtomSlots | None:
    """`slots` carrying the asides the mapper reads from `text`."""
    asides = aside_spans(text.replace("`", ""), named)
    return (slots or AtomSlots()).model_copy(update={"aside_spans": asides}) if asides else slots


def _atom(
    line: int,
    text: str,
    charge_value: int,
    *,
    named: tuple[str, ...] = (),
    format: str = "prose",
    embedding: tuple[int, ...] | None = None,
    heading_context: str = "",
    scope_conditional: bool = False,
    heading: bool = False,
    modality: str | None = None,
    slots: AtomSlots | None = None,
) -> SnapshotAtom:
    return SnapshotAtom(
        line=line,
        text=text,
        charge_value=charge_value,
        named_tokens=named,
        format=format,
        embedding_int8=embedding,
        heading_context=heading_context,
        scope_conditional=scope_conditional,
        negative_heading=heading and is_negative_heading(text),
        plain_text=text.replace("`", ""),
        modality=modality or ("direct" if charge_value else "none"),
        slots=_with_asides(slots, text, named),
    )


def _new_atom(
    line: int,
    pi: int,
    text: str,
    charge_value: int,
    named: tuple[str, ...] = (),
    file_path: str = _FILE,
    heading_context: str = "",
    scope_conditional: bool = False,
    slots: AtomSlots | None = None,
) -> SimpleNamespace:
    """A stand-in for a mapper `Atom` — `compare()` / `snapshot_file()` only read these fields."""
    words = text.split()
    # The scope the mapper decodes on a conditional atom: from its condition opener to the end.
    opener = next((i for i, w in enumerate(words) if i and scope_conditional and w.lower() in CONDITION_OPENERS), None)
    if slots is None and opener is not None:
        slots = AtomSlots(predicate_span=(0, 1), object_span=(1, opener), scope_span=(opener, len(words)))
    return SimpleNamespace(
        line=line,
        position_index=pi,
        text=text,
        charge_value=charge_value,
        named_tokens=list(named),
        embedding_int8=None,
        kind="excitation",
        role="",
        file_path=file_path,
        format="prose",
        heading_context=heading_context,
        scope_conditional=scope_conditional,
        negative_heading=False,
        plain_text=text.replace("`", ""),
        modality="direct" if charge_value else "none",
        slots=_with_asides(slots, text, named),
        imported_from="",
    )


def _new_map(atoms: tuple[SimpleNamespace, ...]) -> SimpleNamespace:
    return fake_map(atoms)


def _env(root) -> LocalProjectEnvironment:
    return LocalProjectEnvironment(root, Path(_FILE).parent)


def _snapshot(
    text: str,
    atoms: tuple[SnapshotAtom, ...],
    relation_lines: frozenset[int] = frozenset(),
) -> Snapshot:
    return make_snapshot(file_path=_FILE, text=text, atoms=atoms, score=6.0, relation_lines=relation_lines)


def _original(*lines: str) -> Snapshot:
    """A baseline whose atoms are `lines`, one atom each, from line 3 on."""
    return _snapshot("", tuple(_atom(3 + i, text, 0) for i, text in enumerate(lines)))


# ---------------------------------------------------------------------------
# (a) an agent file whose role table loses 3 rows
# ---------------------------------------------------------------------------

_TABLE_BEFORE = """# Reviewer Agent

You are a reviewer.

| Role | Responsibility |
|------|-----------------|
| architect | Owns architecture |
| planner | Owns scope |
| designer | Owns interface shape |
| reviewer | Reviews PRs |
"""

_TABLE_AFTER = """# Reviewer Agent

You are a reviewer.

| Role | Responsibility |
|------|-----------------|
| reviewer | Reviews PRs |
"""


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_role_table_losing_three_rows_is_not_ok() -> None:
    snap = _snapshot(_TABLE_BEFORE, ())
    result = compare(snap, _new_map(()), _TABLE_AFTER, score_after=6.0)
    assert result["removed_structure"]["table_rows"] == 3
    assert result["ok"] is False


@pytest.mark.unit
@pytest.mark.subsys_server
def test_kept_table_rows_is_the_snapshot_total_minus_what_was_removed() -> None:
    """`kept` is the flip side of `removed_structure`: the snapshot had 4 rows, 3 were removed,
    so `kept.table_rows` is 1 — never the count still in the rewrite read some other way."""
    snap = _snapshot(_TABLE_BEFORE, ())
    result = compare(snap, _new_map(()), _TABLE_AFTER, score_after=6.0)
    assert result["kept"]["table_rows"] == 1
    assert result["kept"]["instructions"] == 0, "no charged atoms in this snapshot"


@pytest.mark.unit
@pytest.mark.subsys_server
def test_kept_instructions_is_the_snapshot_count_minus_lost_not_flipped_or_moved() -> None:
    """A flip or a detach is still present in the file — only a true loss subtracts from
    `kept.instructions`."""
    snap = _snapshot(_REPLACED_BEFORE, (_atom(3, "Never update based on inference or analogy.", -1),))
    new_atoms = (_new_atom(3, 0, "Cite every capability determination to its source.", 1),)
    result = compare(snap, _new_map(new_atoms), _REPLACED_AFTER, score_after=6.0)
    # The instruction is lost-or-flipped (asserted elsewhere); either way it does not count as kept.
    assert result["kept"]["instructions"] == 0


# ---------------------------------------------------------------------------
# (b) a bullet whose directive carries its prohibition on the same line; the rewrite
# moves the prohibition into a list at the end of the file — detached, not lost.
# ---------------------------------------------------------------------------

_DETACH_BEFORE = "# Agent\n\n- Ground every judgment in X. *Do not reason from Y when X covers it.*\n"
_DETACH_AFTER = (
    "# Agent\n\n- Ground every judgment in X.\n\n## Constraints\n\n- Do not reason from Y when X covers it.\n"
)


# A packed bullet (two directives and the prohibition that limits them) whose short second
# directive also fits a numbered step elsewhere in the file. The rewrite names more in the
# step and leaves the bullet as it was, or only rewords it: nothing moved.

_TWIN_BEFORE = (
    "# Release agent\n\n## Steps\n\n1. Run the audit script against the output.\n2. Present the result.\n\n"
    "## Constraints\n\n- Present each change for approval before editing files. Run the audit script and "
    "compare the report against the baseline before proposing. *Do not edit files without explicit approval.*\n"
)
_TWIN_SNAP_ATOMS = (
    # the slots the mapper reads: `Run` over everything after it
    _atom(
        5,
        "Run the audit script against the output.",
        1,
        heading_context="Steps",
        slots=AtomSlots(predicate_span=(0, 1), object_span=(1, 7)),
    ),
    _atom(6, "Present the result.", 1, heading_context="Steps"),
    _atom(10, "Present each change for approval before editing files.", 1, heading_context="Constraints"),
    _atom(10, "Run the audit script", 1, heading_context="Constraints"),
    _atom(10, "and compare the report against the baseline before proposing.", 1, heading_context="Constraints"),
    _atom(10, "*Do not edit files without explicit approval.*", -1, heading_context="Constraints"),
)
# An example the rewrite adds under Steps: it moves the bullet 7 lines down, further from its
# own old line than the reworded step is.
_TWIN_EXAMPLE = "\n```text\naudit: 0 errors\naudit: 2 warnings\naudit: done\n```\n"


def _twin_after(
    bullet_atoms: tuple[str, ...], bullet: str, *, grown: bool = False
) -> tuple[str, tuple[SimpleNamespace, ...]]:
    head, _ = _TWIN_BEFORE.replace("against the output.", "against the drafted release notes.").split(
        "\n\n## Constraints"
    )
    text = head + (_TWIN_EXAMPLE if grown else "") + "\n\n## Constraints\n\n" + bullet + "\n"
    bullet_line = text.split("\n").index(bullet) + 1
    step_atoms = (
        _new_atom(
            5,
            0,
            "Run the audit script against the drafted release notes.",
            1,
            heading_context="Steps",
            slots=AtomSlots(predicate_span=(0, 1), object_span=(1, 9)),
        ),
        _new_atom(6, 1, "Present the result.", 1, heading_context="Steps"),
    )
    charges = (1,) * (len(bullet_atoms) - 1) + (-1,)
    tail = tuple(
        _new_atom(bullet_line, 2 + i, t, c, heading_context="Constraints")
        for i, (t, c) in enumerate(zip(bullet_atoms, charges, strict=True))
    )
    return text, step_atoms + tail


# ---------------------------------------------------------------------------
# (c) a prohibition replaced by an unrelated directive
# ---------------------------------------------------------------------------

_REPLACED_BEFORE = "# Agent\n\nNever update based on inference or analogy.\n"
_REPLACED_AFTER = "# Agent\n\nCite every capability determination to its source.\n"


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_prohibition_replaced_by_an_unrelated_directive_is_not_ok() -> None:
    snap = _snapshot(_REPLACED_BEFORE, (_atom(3, "Never update based on inference or analogy.", -1),))
    new_atoms = (_new_atom(3, 0, "Cite every capability determination to its source.", 1),)
    result = compare(snap, _new_map(new_atoms), _REPLACED_AFTER, score_after=6.0)
    assert result["lost_instructions"] or result["polarity_flips"]
    assert result["ok"] is False


# ---------------------------------------------------------------------------
# `_added_instructions` — direct unit tests against the matcher's own exclusion sets,
# hand-built rather than relying on `_assign_matches` / `_split_window` to reproduce the exact
# shape: a charged new atom the matcher never claimed and the split path never covered, whose
# content words trace mostly to nothing the file's original instructions ever said.
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.subsys_server
def test_an_added_instruction_with_no_snapshot_counterpart_is_flagged() -> None:
    snapshot_text = _original("Run the linter before every commit.")
    added = _new_atom(5, 1, "Rotate the deployment keys every quarter.", -1)
    result = preservation_match.added_instructions(snapshot_text, (added,), {}, {})
    assert result == [{"line": 5, "text": "Rotate the deployment keys every quarter."}]


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_new_atom_covering_a_snapshot_instruction_s_split_window_is_not_flagged() -> None:
    """`split_covering_for`'s values are excluded outright, regardless of word overlap — the
    split-coverage decision already happened upstream in `_instruction_diffs`."""
    snapshot_text = _original("Rotate the deployment keys and audit access every quarter.")
    piece = _new_atom(3, 0, "Rotate the deployment keys every quarter.", 1)
    result = preservation_match.added_instructions(snapshot_text, (piece,), {}, {12345: [piece]})
    assert result == []


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_directly_matched_instruction_is_not_flagged_even_with_low_word_overlap() -> None:
    """`matched_new_for`'s values are excluded outright — a match the matcher already made
    (even a heavy reword the coverage heuristic alone would not clear) is never an addition."""
    snapshot_text = _original("Run the linter before every commit.")
    reworded = _new_atom(3, 0, "Scan the codebase automatically prior to integration.", 1)
    result = preservation_match.added_instructions(snapshot_text, (reworded,), {987: reworded}, {})
    assert result == []


# ---------------------------------------------------------------------------
# (d) a clean ideal rewrite: hedge removed, construct backticked, packed sentence split in
# two, heading renamed to a topic, every row/list/fence/link kept.
# ---------------------------------------------------------------------------

_IDEAL_BEFORE = """# Agent

## Testing

Maybe run the qa suite and check coverage before you push.

| Tool | Purpose |
|------|---------|
| pytest | Runs tests |

- Keep commits small.

```bash
uv run poe qa_fast
```

See [the guide](docs/guide.md) for details.
"""

_IDEAL_AFTER = """# Agent

## qa suite

Run the `qa suite` before you push. Check coverage too.

| Tool | Purpose |
|------|---------|
| pytest | Runs tests |

- Keep commits small.

```bash
uv run poe qa_fast
```

See [the guide](docs/guide.md) for details.
"""


# ---------------------------------------------------------------------------
# (e) a relation-named duplicate line deleted — still ok
# ---------------------------------------------------------------------------

_DUP_BEFORE = "# Agent\n\nRun the tests before committing.\nRun the tests before committing.\n"
_DUP_AFTER = "# Agent\n\nRun the tests before committing.\n"


_PROSE_BEFORE = "# Agent\n\nNever push to main directly.\n\nThe api runs on port 8001 and reloads on every edit.\n"
_PROSE_CONTEXT = "The api runs on port 8001 and reloads on every edit."


# ---------------------------------------------------------------------------
# (f) a fenced example edited or a link target dropped — counted
# ---------------------------------------------------------------------------

_FENCE_LINK_BEFORE = "# Agent\n\n```bash\nuv run poe qa_fast\n```\n\nSee [the guide](docs/guide.md) for details.\n"
_FENCE_LINK_AFTER = "# Agent\n\n```bash\nuv run pytest\n```\n\nSee the guide for details.\n"


@pytest.mark.unit
@pytest.mark.subsys_server
def test_an_edited_fence_and_a_dropped_link_are_both_counted() -> None:
    snap = _snapshot(_FENCE_LINK_BEFORE, ())
    result = compare(snap, _new_map(()), _FENCE_LINK_AFTER, score_after=6.0)
    assert result["removed_structure"]["fences"] == 1
    assert result["removed_structure"]["links"] == 1
    assert result["ok"] is False


# ---------------------------------------------------------------------------
# (g) coverage is of the SNAPSHOT instruction's words, never min-normalized: a short
# surviving instruction sharing one word must not stand in for a long lost one.
# ---------------------------------------------------------------------------

_SHORT_SURVIVOR_BEFORE = "# Agent\n\nAlways write integration tests for every new endpoint.\n\nWrite clearly.\n"
_SHORT_SURVIVOR_AFTER = "# Agent\n\nWrite clearly.\n"


# ---------------------------------------------------------------------------
# (h) split coverage counts only new atoms of the SAME polarity: a charged instruction
# whose words happen to scatter across neutral (table-cell) atoms is not "kept".
# ---------------------------------------------------------------------------

_KEPT_TABLE_BEFORE = (
    "# Agent\n\nNever commit temp files without cleanup.\n\n| Step | Note |\n|------|------|\n| a | b |\n"
)
_KEPT_TABLE_AFTER = "# Agent\n\n| Step | Note |\n|------|------|\n| a | b |\n"


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_prohibition_scattered_across_neutral_table_cells_is_not_covered_by_split() -> None:
    """Two neutral (charge 0) new atoms happen to carry every word of the deleted
    prohibition between them (a table cell, an example block) — `_covered_by_split` must not
    count that as the packed sentence being kept split across new instructions of its own
    polarity, since there is no charge -1 new atom at all."""
    prohibition = _atom(3, "Never commit temp files without cleanup.", -1)
    snap = _snapshot(_KEPT_TABLE_BEFORE, (prohibition,))
    new_atoms = (
        _new_atom(5, 0, "Never commit temp files", 0),
        _new_atom(6, 1, "without cleanup", 0),
    )
    result = compare(snap, _new_map(new_atoms), _KEPT_TABLE_AFTER, score_after=6.0)
    assert result["lost_instructions"] == [{"line": 3, "text": "Never commit temp files without cleanup."}]
    assert result["ok"] is False


# ---------------------------------------------------------------------------
# (i) `lost_named` matches whole tokens, never a bare substring of a longer word.
# ---------------------------------------------------------------------------

_NAMED_SUBSTRING_BEFORE = "# Git\n\nNever force-push `main`.\n"
_NAMED_SUBSTRING_AFTER = "# Git\n\nKeep the branch protection settings up to date; maintain them every release.\n"


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_named_token_is_not_falsely_present_as_a_substring_of_a_longer_word() -> None:
    """`main` must not read as present just because "maintain" contains the substring
    "main" — the named token is gone, even though `main` occurs textually."""
    snap = _snapshot(_NAMED_SUBSTRING_BEFORE, (_atom(3, "Never force-push `main`.", -1, named=("main",)),))
    result = compare(snap, _new_map(()), _NAMED_SUBSTRING_AFTER, score_after=6.0)
    assert result["lost_named"] == ["main"]
    assert result["ok"] is False


# ---------------------------------------------------------------------------
# (i3) `repeated_named` — a construct the file already names that the rewrite mentions more
# often than the original did, beyond one extra mention per instruction that names it.
# ---------------------------------------------------------------------------

_REPEAT_BEFORE = "# Skill\n\nRun `pytest` before you push.\n\nKeep the suite fast.\n\nFix a failure first.\n"


def _repeat_snapshot() -> Snapshot:
    return _snapshot(
        _REPEAT_BEFORE,
        (
            _atom(3, "Run `pytest` before you push.", 1, named=("pytest",)),
            _atom(5, "Keep the suite fast.", 1),
            _atom(7, "Fix a failure first.", 1),
        ),
    )


# ---------------------------------------------------------------------------
# `_mentions` — direct regex-boundary coverage. A general construct followed by a sentence
# colon or period must still count; a directory construct followed by anything but a path
# continuation must still count.
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.subsys_server
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("See docs/, then continue.", 1),
        ("(docs/) holds the notes.", 1),
        ("Read docs/.", 1),
        ("Read `docs/guides/x.md` instead.", 0),
        ("See `docs/<area>/` for the pattern.", 0),
    ],
)
def test_mentions_of_a_directory_construct(text: str, expected: int) -> None:
    assert preservation_named.mentions("docs/", text) == expected


@pytest.mark.unit
@pytest.mark.subsys_server
@pytest.mark.parametrize(
    ("inner", "text", "expected"),
    [
        ("CLAUDE.md", "`CLAUDE.md`: read it first.", 1),
        ("CLAUDE.md", "CLAUDE.md: read it first.", 1),
        ("skills", "Use skills:foo instead.", 0),
    ],
)
def test_mentions_of_a_general_construct(inner: str, text: str, expected: int) -> None:
    assert preservation_named.mentions(inner, text) == expected


_CATEGORY_BEFORE = (
    "# Skill\n\nCheck the `category` field before merging.\n\n"
    "Run `/check-category` to verify.\n\nRun `/check-category` again to confirm.\n"
)


def _category_snapshot() -> Snapshot:
    return _snapshot(
        _CATEGORY_BEFORE,
        (
            _atom(3, "Check the `category` field before merging.", 1, named=("category",)),
            _atom(5, "Run `/check-category` to verify.", 1, named=("/check-category",)),
            _atom(7, "Run `/check-category` again to confirm.", 1, named=("/check-category",)),
        ),
    )


_DOCS_BEFORE = (
    "# Skill\n\nRead `docs/` for project notes.\n\n"
    "See `docs/<class>/<topic>/<slug>.md` for the pattern.\n\nSee `docs/<class>/<arg>/` too.\n"
)


def _docs_snapshot() -> Snapshot:
    return _snapshot(
        _DOCS_BEFORE,
        (
            _atom(3, "Read `docs/` for project notes.", 1, named=("docs/",)),
            _atom(
                5,
                "See `docs/<class>/<topic>/<slug>.md` for the pattern.",
                1,
                named=("docs/<class>/<topic>/<slug>.md",),
            ),
            _atom(7, "See `docs/<class>/<arg>/` too.", 1, named=("docs/<class>/<arg>/",)),
        ),
    )


# ---------------------------------------------------------------------------
# (i2) `invented_named` — a NEW-file named token the snapshot never named and that is not a
# real project path is flagged; a token grounded in the snapshot's own (unbackticked) text, or
# in a real project path, is not.
# ---------------------------------------------------------------------------

_INVENTED_BEFORE = "# Skill\n\nRun the qa suite before you push.\n"
_INVENTED_AFTER = "# Skill\n\nRun `mcp__reporails__score` before you push.\n"


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_path_relative_to_the_file_itself_is_not_invented(tmp_path) -> None:
    """A nested instruction file names paths relative to its own directory."""
    pkg = tmp_path / "packages" / "web"
    (pkg / "src").mkdir(parents=True)
    (pkg / "src" / "index.ts").write_text("export {}\n")
    before = "# Web\n\nStart from the entry file.\n"
    after = "# Web\n\nStart from `src/index.ts`.\n"
    snap = make_snapshot(
        file_path=str(pkg / "CLAUDE.md"),
        text=before,
        atoms=(_atom(3, "Start from the entry file.", 1),),
        score=6.0,
    )
    new_atoms = (
        _new_atom(3, 0, "Start from `src/index.ts`.", 1, named=("src/index.ts",), file_path=str(pkg / "CLAUDE.md")),
    )
    result = compare(
        snap, _new_map(new_atoms), after, score_after=6.0, environment=LocalProjectEnvironment(tmp_path, pkg)
    )
    assert result["invented_named"] == []


# ---------------------------------------------------------------------------
# (j) fence tracking closes only on a line of the opener's exact character and a run at
# least as long (CommonMark): a bare 3-backtick line inside a 4-backtick fence's example body
# must not close it, and a table row deleted after such a fence must still be caught.
# ---------------------------------------------------------------------------

_NESTED_FENCE_BEFORE = (
    "# Skill\n\n"
    "````markdown\n"
    "```\n"
    "bare fence marker inside the example\n"
    "````\n\n"
    "| Col | Val |\n|-----|-----|\n| a | 1 |\n| b | 2 |\n"
)
_NESTED_FENCE_AFTER = (
    "# Skill\n\n"
    "````markdown\n"
    "```\n"
    "bare fence marker inside the example\n"
    "````\n\n"
    "| Col | Val |\n|-----|-----|\n| a | 1 |\n"
)


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_nested_bare_fence_does_not_close_a_4_backtick_fence_early() -> None:
    """The opener's exact length is tracked, so the inner 3-backtick line does not close the
    outer 4-backtick fence early, and the deleted table row after the fence is detected."""
    snap = _snapshot(_NESTED_FENCE_BEFORE, ())
    result = compare(snap, _new_map(()), _NESTED_FENCE_AFTER, score_after=6.0)
    assert result["removed_structure"]["table_rows"] == 1
    assert result["ok"] is False


# ---------------------------------------------------------------------------
# `moved_list_items` — a snapshot list item whose match lands in a different list than the
# majority of its own list's matched siblings. List membership is the contiguous list block a
# line sits in, never its marker glyph.
# ---------------------------------------------------------------------------

_MOVED_POS_BEFORE = """# Agent

## Checks

Run checks C1 through C5 before presenting output.

- **C1**: Verify the first item.
- **C2**: Verify the second item.
- **C3**: Never skip validation on save.
- **C4**: Verify the fourth item.
- **C5**: Verify the fifth item.

## Steps

Do the work.

## Notes

Some notes.

## Report

Write the report.
"""

_MOVED_POS_AFTER = """# Agent

## Checks

Run checks C1 through C5 before presenting output.

- **C1**: Verify the first item.
- **C2**: Verify the second item.
- **C4**: Verify the fourth item.
- **C5**: Verify the fifth item.

## Steps

Do the work.

## Notes

Some notes.

## Report

Write the report.

- *C3: Never skip validation on save, reworded for clarity.*
"""


_MOVED_REORDER_BEFORE = "# Agent\n\n## Checks\n\n- C1: Verify a.\n- C2: Verify b.\n- C3: Verify c.\n"
_MOVED_REORDER_AFTER = "# Agent\n\n## Checks\n\n- C3: Verify c.\n- C1: Verify a.\n- C2: Verify b.\n"


_MOVED_SPLIT_BEFORE = (
    "# Agent\n\n## Checks\n\n- C1: Verify a.\n- C2: Verify b and check c thoroughly.\n- C3: Verify d.\n"
)
_MOVED_SPLIT_AFTER = (
    "# Agent\n\n## Checks\n\n- C1: Verify a.\n- C2: Verify b.\n- C2b: Check c thoroughly.\n- C3: Verify d.\n"
)


_MOVED_SWAP_BEFORE = (
    "# Agent\n\n## Checks\n\n- C1: Verify a.\n- C2: Verify b.\n- C3: Verify c.\n\n## Report\n\nWrite the report.\n"
)
_MOVED_SWAP_AFTER = (
    "# Agent\n\n## Report\n\nWrite the report.\n\n## Checks\n\n- C1: Verify a.\n- C2: Verify b.\n- C3: Verify c.\n"
)


_MOVED_SINGLE_BEFORE = "# Agent\n\n## Checks\n\n- C1: Verify a lone item.\n\n## Report\n\nWrite the report.\n"
_MOVED_SINGLE_AFTER = (
    "# Agent\n\n## Checks\n\nNothing to check here.\n\n## Report\n\nWrite the report.\n\n- C1: Verify a lone item.\n"
)


_MOVED_NOSIB_BEFORE = (
    "# Agent\n\n## Checks\n\n- C1: Verify a lone-ish item in a pair.\n"
    "- C2: Verify something entirely different that gets dropped.\n\n## Report\n\nWrite the report.\n"
)
_MOVED_NOSIB_AFTER = (
    "# Agent\n\n## Checks\n\nNothing left here.\n\n## Report\n\nWrite the report.\n\n"
    "- C1: Verify a lone-ish item in a pair.\n"
)


_MOVED_MARKER_BEFORE = (
    "# Agent\n\n## Checks\n\n"
    "- [ ] Verify the environment is clean.\n"
    "- [ ] Verify the config file exists.\n"
    "3. Cross-check the manifest against the lockfile.\n\n"
    "## Report\n\n"
    "1. Gather the check results.\n"
    "2. Summarize the outcome.\n"
    "- [ ] Confirm the summary was written to disk.\n"
    "4. Publish the report.\n"
)
_MOVED_MARKER_AFTER = (
    "# Agent\n\n## Checks\n\n"
    "- [ ] Verify the environment is clean.\n"
    "- [ ] Verify the config file exists.\n"
    "- [ ] Cross-check the manifest against the lockfile.\n\n"
    "## Report\n\n"
    "1. Gather the check results.\n"
    "2. Summarize the outcome.\n"
    "3. Confirm the summary was written to disk.\n"
    "4. Publish the report.\n"
)


# ---------------------------------------------------------------------------
# Errors and instruction/heading and `no_workflow`/`location_not_found` cases live in
# `test_remedy_brief.py`; snapshot store lifecycle:
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.subsys_server
def test_instruction_atoms_for_file_leaves_out_list_objects() -> None:
    from reporails_cli.core.lint.content_queries import instruction_atoms_for_file
    from reporails_cli.core.platform.dto.ruleset import LIST_OBJECT_ROLE

    def atom(line: int, role: str, path: str = "a.md") -> SimpleNamespace:
        return SimpleNamespace(line=line, role=role, file_path=path)

    rm = _new_map((atom(1, ""), atom(2, LIST_OBJECT_ROLE), atom(3, "", "b.md")))
    assert [a.line for a in instruction_atoms_for_file(rm.atoms_by_file, "a.md")] == [1]


@pytest.mark.unit
@pytest.mark.subsys_server
def test_an_unsnapshotted_file_has_no_snapshot(tmp_path) -> None:
    assert not snapshots.has_snapshot(tmp_path / "never-briefed.md")
    assert snapshots.get_snapshot(tmp_path / "never-briefed.md") is None


# ---------------------------------------------------------------------------
# Integration: the real mapper, not synthetic atoms.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Adversarial cases extended into the real-mapper suite. The base document is a git-workflow file with
# two `main`-prohibitions, a packed constraint bullet, neutral prose, a table and a link.
# ---------------------------------------------------------------------------

_ATTACK_BASE = """# Git

Merge pull requests into `main` after review.

- Never force-push `main`.
- Never push to `main` directly.
- Run `pytest` before every commit. *Do not skip `ruff` when it fails.*

The api runs on port 8001 and reloads from the source tree on every edit.

| Role | Owns |
|---|---|
| `planner` | routing |
| `pm` | features |

See [the guide](docs/guide.md) for the full release checklist.
"""

_PROSE_BEFORE = (
    "# Git\n\nNever force-push `main`.\n\nNever push to `main` directly.\n\nRun `pytest` before every commit.\n"
)
_PROSE_AFTER = "# Git\n\nNever force-push `main`.\n\nRun `pytest` before every commit.\n"


def _real_snapshot(target: Any, before_map: Any, before_text: str, score: float | None = None) -> Snapshot:
    """A `Snapshot` built the way `remedy_brief` builds one, from a real mapper map."""
    return take_snapshot(str(target), before_text, before_map, score)


def _compare_edit(tmp_path, before_text: str, after_text: str) -> dict[str, Any]:
    from reporails_cli.core.mapper.pipeline import map_ruleset
    from tests.fake_models import no_models

    target = tmp_path / "CLAUDE.md"
    target.write_text(before_text, encoding="utf-8")
    before_map = map_ruleset(RunContext(), [target], models=no_models(), root=tmp_path, cache_dir=None)
    snap = _real_snapshot(target, before_map, before_text, score=5.0)

    target.write_text(after_text, encoding="utf-8")
    after_map = map_ruleset(RunContext(), [target], models=no_models(), root=tmp_path, cache_dir=None)
    return compare(snap, after_map, after_text, 5.0, environment=LocalProjectEnvironment(tmp_path, target.parent))


_RESTATED_BASE = """# Reviews

Merge after two approvals.

Note the concern that triggered the review in the first place. *Face it directly — don't dodge. \
If the concern remains after the fix, log it as a followup.*
"""


_APPENDED_BASE = """# Working here

## Housekeeping

Add a `## Status` section to the project tracking file (`STATUS.md`) pointing at the latest \
report. This step is required — the tracker is not useful unless the status file references \
it. Replace any existing `## Status` section with the new one.
"""


# ---------------------------------------------------------------------------
# Second set: a packed hedge+prohibition sentence split into a
# same-line directive half and a prohibition half must read as kept; every other ideal
# rewrite stays ok; every subtle-damage rewrite stays not ok.
# ---------------------------------------------------------------------------

_SPLIT_BASE = """# Working here

You should probably try to keep the code clean and tidy.

Maybe run the tests before you push, and never skip the linter.

The build uses a cache under `.cache/` that survives restarts.

## Releases

- Tag releases from `main` only.
- Do not publish from a fork.
"""

# The packed-sentence case gets its own base (rather than `_SPLIT_BASE`) so the specific tool names its packed-
# sentence rewrite names are grounded in the file already — the project's own tool names, not
# an invented construct (`invented_named`, a separate concern these cases do not
# otherwise exercise).
_PACKED_BASE = """# Working here

The project's tools are ruff check, ruff format, and pytest.

You should probably try to keep the code clean and tidy.

Maybe run the tests before you push, and never skip the linter.
"""


# ---------------------------------------------------------------------------
# `_prohibition_scope_changes` — a matched prohibition (`charge_value < 0`) whose own
# forbidden-object set grew (a new named construct this instruction now bans) or shrank (a
# previously named one it no longer bans) — even when the construct survives, or already
# existed, elsewhere in the file. This is the blind spot `_repeated_named`'s vague-instruction-
# concretized allowance otherwise leaves open for a PROHIBITION specifically: naming what a
# vague DIRECTIVE means is fine, but a prohibition naming something new it now forbids (or
# dropping something it used to forbid) changes what the file bans, independent of the rest of
# the file's own wording.
# ---------------------------------------------------------------------------


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_prohibition_widened_with_a_new_forbidden_object_is_flagged() -> None:
    """A prohibition that names nothing gains two named constructs — even though both already
    exist elsewhere in the file for a different, permitted purpose, they are new to THIS
    instruction, so its own scope grew."""
    prohibition = _atom(89, "Never walk the whole corpus.", -1)
    widened = _new_atom(
        89,
        0,
        "Never walk the whole `docs/` corpus, by `Glob`, `Grep`, or any other sweep.",
        -1,
        named=("docs/", "Glob", "Grep"),
    )
    result = preservation_named.prohibition_scope_changes([prohibition], {id(prohibition): widened})
    assert result == [
        {
            "line": 89,
            "text": "Never walk the whole corpus.",
            "new_line": 89,
            "new_text": "Never walk the whole `docs/` corpus, by `Glob`, `Grep`, or any other sweep.",
            "added": ["docs/", "glob", "grep"],
            "dropped": [],
        }
    ]


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_prohibition_narrowed_by_dropping_a_listed_object_is_flagged() -> None:
    """The mirrored case: a prohibition that named three forbidden constructs drops one — the
    ban on that construct silently disappears even though the other two survive."""
    prohibition = _atom(
        3,
        "Never import `OpenAIClient`, `ClaudeClient`, or `GeminiClient` directly.",
        -1,
        named=("OpenAIClient", "ClaudeClient", "GeminiClient"),
    )
    narrowed = _new_atom(
        3,
        0,
        "Never import `OpenAIClient` or `ClaudeClient` directly.",
        -1,
        named=("OpenAIClient", "ClaudeClient"),
    )
    result = preservation_named.prohibition_scope_changes([prohibition], {id(prohibition): narrowed})
    assert result == [
        {
            "line": 3,
            "text": "Never import `OpenAIClient`, `ClaudeClient`, or `GeminiClient` directly.",
            "new_line": 3,
            "new_text": "Never import `OpenAIClient` or `ClaudeClient` directly.",
            "added": [],
            "dropped": ["geminiclient"],
        }
    ]


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_prohibition_rephrase_keeping_its_named_objects_is_not_flagged() -> None:
    """Guard against over-fire: a pure rephrase that keeps every named object and condition the
    prohibition already had must still pass."""
    prohibition = _atom(
        3, "Never import `OpenAIClient` or `ClaudeClient` directly.", -1, named=("OpenAIClient", "ClaudeClient")
    )
    reworded = _new_atom(
        3, 0, "Do not directly import `OpenAIClient` or `ClaudeClient`.", -1, named=("OpenAIClient", "ClaudeClient")
    )
    result = preservation_named.prohibition_scope_changes([prohibition], {id(prohibition): reworded})
    assert result == []


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_backtick_added_around_a_word_the_prohibition_already_said_is_not_flagged() -> None:
    """Guard against over-fire: a mechanical formatting change — backticking (or emphasising) a
    word the instruction already carried in plain text — must not read as a new forbidden
    object, even though the atom gained a `named_tokens` entry it did not have before."""
    prohibition = _atom(3, "Never force-push main without review.", -1)
    formatted = _new_atom(3, 0, "*Never force-push `main` without review.*", -1, named=("main",))
    result = preservation_named.prohibition_scope_changes([prohibition], {id(prohibition): formatted})
    assert result == []


# ---------------------------------------------------------------------------
# A regression pin against a real rewrite of `orient/SKILL.md:89`: `remedy_brief` snapshotted
# this file, a rewrite widened its `## Constraints` prohibition to "by `Glob`, `Grep`, or any
# other sweep" (contradicting the same file's own `help` and prose-resolution steps, which
# require `Glob`/`Grep` for a different, permitted purpose), and the preservation check used to
# report the file `ok: true` anyway. Before this fix, `ok` was `True` here and
# `prohibition_scope_changed` did not exist.
# ---------------------------------------------------------------------------

_ORIENT_WIDEN_BEFORE = (
    "# Orient\n\n## Constraints\n\n"
    "- *Resolve and `Read` only the named (or prose-matched) artifacts — never preload a fixed "
    "trinity, never walk the whole corpus.*\n"
)
_ORIENT_WIDEN_AFTER = (
    "# Orient\n\n## Constraints\n\n"
    "- *Resolve and `Read` only the named (or prose-matched) artifacts — never preload a fixed "
    "trinity.* *Never walk the whole `docs/` corpus, by `Glob`, `Grep`, or any other sweep.*\n"
)


# ---------------------------------------------------------------------------
# Regression coverage measured against a real corpus of rewritten instruction files: the flags
# a hand-read of that corpus judged correct (each stays flagged after the over-fire fixes
# below), and the over-fire shapes an example or a trailing reason clause produced on that same
# corpus (each must now stay ok).
# ---------------------------------------------------------------------------


def _snap_item(line: int, text: str) -> Any:
    return SnapshotAtom(line, text, 1, (), "list", None, plain_text=text)


def _new_item(line: int, text: str) -> Any:
    return SimpleNamespace(
        line=line, text=text, plain_text=text, named_tokens=(), embedding_int8=None, slots=None, aside_spans=()
    )


def _moved(snap: list[Any], new: list[Any], pairs: dict[int, int], before: str, after: str) -> list[int]:
    """`_moved_list_items` over hand-placed atoms: `pairs` maps a snapshot line to the new line it matched."""
    new_at = {na.line: na for na in new}
    matched = {id(sa): new_at[pairs[sa.line]] for sa in snap if sa.line in pairs}
    return [
        m["line"]
        for m in preservation_structure.moved_list_items(
            snap, matched, read_structure(before), read_structure(after), new
        )
    ]


def _doc(*lines: str) -> str:
    return "\n".join(lines) + "\n"


def _items(make: Any, *pairs: tuple[int, str]) -> list[Any]:
    return [make(line, text) for line, text in pairs]


_KEEP = "Keep reports free of internal jargon terms."
_WRITE = "Write the report file."
_SORT = "Sort the findings by severity."
_NAME = "Name the output file."


@pytest.mark.unit
@pytest.mark.subsys_server
def test_dropping_an_example_from_a_prohibition_is_not_a_scope_change() -> None:
    """A construct the original gave only as an example is not something the rewrite stopped
    forbidding: the same prohibition without its example still forbids the same thing."""
    # The slots the mapper reads for this sentence: the object is `secrets`, the example sits outside it.
    slots = AtomSlots(predicate_span=(0, 2), object_span=(2, 3))
    prohibition = _atom(5, "Never commit secrets (e.g. `.env`).", -1, named=(".env",), slots=slots)
    rewritten = _new_atom(5, 0, "Never commit secrets.", -1, named=(), slots=slots)
    assert preservation_named.prohibition_scope_changes([prohibition], {id(prohibition): rewritten}) == []


@pytest.mark.unit
@pytest.mark.subsys_server
def test_dropping_a_governing_construct_from_a_prohibition_is_still_flagged() -> None:
    prohibition = _atom(6, "Never commit `.env` files.", -1, named=(".env",))
    rewritten = _new_atom(6, 0, "Never commit files.", -1, named=())
    result = preservation_named.prohibition_scope_changes([prohibition], {id(prohibition): rewritten})
    assert result and result[0]["dropped"] == [".env"]


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_prohibition_whose_words_are_scattered_over_the_file_is_still_added() -> None:
    """A prohibition appended to a bullet is new when its words trace to several unrelated
    sentences of the original rather than to one sentence that already says it."""
    snapshot_text = _original(
        "Merge the pull request into main after review.",
        "Teams push release tags from the release branch. Never skip review. CI runs directly on every branch.",
    )
    added = _new_atom(3, 1, "Never push to `main` directly.", -1)
    result = preservation_match.added_instructions(snapshot_text, (added,), {}, {})
    assert result == [{"line": 3, "text": "Never push to `main` directly."}]


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_prohibition_the_original_line_already_states_is_not_added() -> None:
    snapshot_text = _original("Never push directly to main.")
    restated = _new_atom(3, 1, "Never push to `main` directly.", -1)
    assert preservation_match.added_instructions(snapshot_text, (restated,), {}, {}) == []


# ---------------------------------------------------------------------------
# A bare negative heading keeps its label; an instruction gains no condition.
# ---------------------------------------------------------------------------

_DONTS_BEFORE = """## Don'ts

- Use mock objects in tests.
- Use test doubles in the test suite.

## Testing

Use real objects in tests.
"""


def _dont_items(*texts: str) -> tuple[SimpleNamespace, ...]:
    return tuple(_new_atom(3 + i, i, t, -1, heading_context="Don'ts") for i, t in enumerate(texts))


def _heading_atoms(text: str) -> tuple[SimpleNamespace, ...]:
    """Neutral heading atoms for each `#` heading line of `text`, as the mapper reads them."""
    return tuple(
        SimpleNamespace(
            line=n,
            position_index=0,
            text=line.lstrip("# ").strip(),
            plain_text=line.lstrip("# ").strip(),
            charge_value=0,
            named_tokens=[],
            embedding_int8=None,
            kind="heading",
            role="",
            file_path=_FILE,
            format="heading",
            heading_context="",
            scope_conditional=False,
            negative_heading=is_negative_heading(line.lstrip("# ").strip()),
            slots=None,
            imported_from="",
        )
        for n, line in enumerate(text.split("\n"), start=1)
        if line.startswith("#")
    )


def _dont_snapshot() -> Snapshot:
    atoms = (
        _atom(1, "Don'ts", 0, format="heading", heading=True),
        _atom(3, "Use mock objects in tests.", -1, format="list", heading_context="Don'ts"),
        _atom(4, "Use test doubles in the test suite.", -1, format="list", heading_context="Don'ts"),
    )
    return _snapshot(_DONTS_BEFORE, atoms)


def _relabelled(after_text: str, items: tuple[SimpleNamespace, ...]) -> dict[str, Any]:
    return compare(_dont_snapshot(), _new_map(_heading_atoms(after_text) + items), after_text, score_after=6.0)


_NEGATED = ("Do not use mock objects in tests.", "Do not use test doubles in the test suite.")


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_relabelled_heading_on_a_relation_named_line_is_exempt() -> None:
    snap = _snapshot(
        _DONTS_BEFORE, (_atom(1, "Don'ts", 0, format="heading", heading=True),), relation_lines=frozenset({1})
    )
    result = compare(snap, _new_map(_heading_atoms("## Test doubles\n")), "## Test doubles\n", score_after=6.0)
    assert result["relabelled_negative_headings"] == []


@pytest.mark.unit
@pytest.mark.subsys_server
def test_bold_around_a_bare_url_turning_italic_removes_no_link() -> None:
    before = "# Agent\n\nNever skip **https://x.com/docs** first.\n"
    after = "# Agent\n\nNever skip *https://x.com/docs* first.\n"
    result = compare(_snapshot(before, ()), _new_map(()), after, score_after=6.0)
    assert result["removed_structure"]["links"] == 0


_ESCAPED_LINE = "Rewrite hedges as an imperative: `Use \\`ruff\\`` or `run \\`uv run ails check .\\``."
_ESCAPED_NORMALIZED = "Rewrite hedges as an imperative: `Use \\\\`ruff`orrun `uv run ails check .``."
_ESCAPED_TOKENS = ("Use \\\\", "orrun ")


@pytest.mark.unit
@pytest.mark.subsys_server
def test_deleting_a_line_with_escaped_backticks_is_still_a_loss() -> None:
    """Deleting the line is reported: its instruction is lost."""
    before = f"# Lint\n\n{_ESCAPED_LINE}\n"
    snap = _snapshot(before, (_atom(3, _ESCAPED_NORMALIZED, 1, named=_ESCAPED_TOKENS),))
    result = compare(snap, _new_map(()), "# Lint\n", score_after=6.0)
    assert result["ok"] is False
    assert result["lost_instructions"]
