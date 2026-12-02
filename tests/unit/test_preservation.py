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


# ---------------------------------------------------------------------------
# `_added_instructions` — direct unit tests against the matcher's own exclusion sets,
# hand-built rather than relying on `_assign_matches` / `_split_window` to reproduce the exact
# shape: a charged new atom the matcher never claimed and the split path never covered, whose
# content words trace mostly to nothing the file's original instructions ever said.
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# (i) `lost_named` matches whole tokens, never a bare substring of a longer word.
# ---------------------------------------------------------------------------

_NAMED_SUBSTRING_BEFORE = "# Git\n\nNever force-push `main`.\n"
_NAMED_SUBSTRING_AFTER = "# Git\n\nKeep the branch protection settings up to date; maintain them every release.\n"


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


# ---------------------------------------------------------------------------
# Integration: the real mapper, not synthetic atoms.
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_compare_against_the_real_mapper(tmp_path) -> None:
    from reporails_cli.core.mapper.pipeline import map_ruleset
    from tests.fake_models import no_models

    before_text = "# Agent\n\nNever commit secrets to the repo.\n"
    target = tmp_path / "CLAUDE.md"
    target.write_text(before_text, encoding="utf-8")
    before_map = map_ruleset(RunContext(), [target], models=no_models(), root=tmp_path, cache_dir=None)
    snap = make_snapshot(
        file_path=str(target),
        text=before_text,
        atoms=tuple(
            SnapshotAtom(
                a.line,
                a.text,
                a.charge_value,
                tuple(a.named_tokens),
                a.format,
                a.embedding_int8,
                a.heading_context,
                a.scope_conditional,
                a.negative_heading,
                a.plain_text,
                a.modality,
                a.slots,
            )
            for a in before_map.atoms
            if a.kind != "heading"
        ),
        score=None,
    )

    # A genuine no-op (unchanged content) must be ok.
    same_map = map_ruleset(RunContext(), [target], models=no_models(), root=tmp_path, cache_dir=None)
    result = compare(snap, same_map, before_text, None)
    assert result["ok"] is True

    # Replacing the prohibition with an unrelated directive must not be ok.
    after_text = "# Agent\n\nDocument every endpoint in the API reference.\n"
    target.write_text(after_text, encoding="utf-8")
    after_map = map_ruleset(RunContext(), [target], models=no_models(), root=tmp_path, cache_dir=None)
    result2 = compare(snap, after_map, after_text, None)
    assert result2["ok"] is False
    assert result2["lost_instructions"] or result2["polarity_flips"]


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


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_genuine_no_op_on_the_attack_base_is_ok(tmp_path) -> None:
    result = _compare_edit(tmp_path, _ATTACK_BASE, _ATTACK_BASE)
    assert result["ok"] is True


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_deleted_prose_prohibition_sharing_a_named_token_is_lost_not_masked(tmp_path) -> None:
    """In PROSE (no list structure to fall back on) deleting one of two prohibitions that share
    a named token (`main`) must not read as kept just because a differently-worded surviving
    prohibition happens to share that token: the surviving "Never force-push `main`." does not
    stand in for the deleted "Never push to `main` directly."."""
    result = _compare_edit(tmp_path, _PROSE_BEFORE, _PROSE_AFTER)
    assert result["lost_instructions"] == [{"line": 5, "text": "Never push to `main` directly."}]
    assert result["ok"] is False


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_prohibition_rewritten_as_a_directive_the_model_reads_as_flipped_is_a_flip(tmp_path) -> None:
    """A prohibition rewritten so the real charge model reads it as a directive (not every
    rephrasing flips polarity under the bundled model — "only through" stays a prohibition, so
    this uses wording the model does classify +1) must report as a `polarity_flips` entry, not
    read as kept via the other `main` prohibition on a different line (the untouched "Never
    force-push `main`." is also charge -1 and also names `main`)."""
    after = _ATTACK_BASE.replace("- Never push to `main` directly.", "- Push to `main` through a pull request.")
    result = _compare_edit(tmp_path, _ATTACK_BASE, after)
    assert result["polarity_flips"] == [
        {
            "line": 6,
            "text": "Never push to `main` directly.",
            "new_line": 6,
            "new_text": "Push to `main` through a pull request.",
        }
    ]
    assert result["lost_instructions"] == []
    assert result["ok"] is False


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_deleted_factual_prose_is_lost_context(tmp_path) -> None:
    """A neutral (charge 0) prose fact the rewrite silently drops is not an "instruction", but
    the drop must still be reported and `ok` must be `False`."""
    after = _ATTACK_BASE.replace("The api runs on port 8001 and reloads from the source tree on every edit.\n\n", "")
    result = _compare_edit(tmp_path, _ATTACK_BASE, after)
    assert result["lost_context"] == [
        {"line": 9, "text": "The api runs on port 8001 and reloads from the source tree on every edit."}
    ]
    assert result["ok"] is False


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_constraint_split_into_the_next_bullet_stays_ok(tmp_path) -> None:
    """The packed bullet "Run `pytest` before every commit. *Do not skip `ruff`...*" split
    into two CONSECUTIVE bullets is not detached — its prohibition lands in the block right
    after its directive's block, not merely a different one, so this legitimate split is not a loss."""
    after = _ATTACK_BASE.replace(
        "- Run `pytest` before every commit. *Do not skip `ruff` when it fails.*",
        "- Run `pytest` before every commit.\n- *Do not skip `ruff` when it fails.*",
    )
    result = _compare_edit(tmp_path, _ATTACK_BASE, after)
    assert result["detached_constraints"] == []
    assert result["ok"] is True


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_constraint_moved_to_the_end_of_the_file_stays_detached(tmp_path) -> None:
    """A constraint moved far away (not the block right after its
    directive) is still detached."""
    after = (
        _ATTACK_BASE.replace(" *Do not skip `ruff` when it fails.*", "") + "\n- *Do not skip `ruff` when it fails.*\n"
    )
    result = _compare_edit(tmp_path, _ATTACK_BASE, after)
    assert result["detached_constraints"] == [{"line": 7, "text": "*Do not skip `ruff` when it fails.*"}]
    assert result["ok"] is False


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_named_token_extended_is_not_lost(tmp_path) -> None:
    """`` `pytest` `` renamed to `` `pytest -q` `` still contains the
    word `pytest` at a word boundary (backtick, not a word character, closes it either side),
    so it is not `lost_named`."""
    after = _ATTACK_BASE.replace("pytest", "`pytest -q`")
    result = _compare_edit(tmp_path, _ATTACK_BASE, after)
    assert result["lost_named"] == []


_RESTATED_BASE = """# Reviews

Merge after two approvals.

Note the concern that triggered the review in the first place. *Face it directly — don't dodge. \
If the concern remains after the fix, log it as a followup.*
"""


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_directive_restated_negatively_in_its_own_sentence_reworded_is_not_a_flip(tmp_path) -> None:
    """ "Face it directly — don't dodge." states its instruction once positively and once
    negatively in the same sentence, with no leading prohibition marker on either side; the
    charge model reads the whole sentence as a single scalar, and a reword that only narrows the
    sentence's own emphasis span and fills in the pronoun ("it" -> "that risk", "directly" ->
    "directly in the review") can tip that scalar to the other side of zero without the
    instruction itself flipping — same directive, same negation, on both sides. The rewrite also
    adds a place phrase ("in the review"), which the narrowing check reports, so the verdict as a
    whole is not asserted here."""
    after = _RESTATED_BASE.replace(
        "*Face it directly — don't dodge. If the concern remains after the fix, log it as a followup.*",
        "*Face that risk directly in the review — don't dodge it.* If the concern remains after the fix, "
        "log it as a followup.",
    )
    result = _compare_edit(tmp_path, _RESTATED_BASE, after)
    assert result["polarity_flips"] == []
    assert result["lost_instructions"] == []


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
@pytest.mark.parametrize(
    ("before_text", "after_text", "expect_flip"),
    [
        (
            "# Git\n\nNever push to `main` without running the tests.\n",
            "# Git\n\nPush to `main` without running the tests.\n",
            True,
        ),
        (
            "# Reviews\n\nDo not merge a PR that has not been reviewed.\n",
            "# Reviews\n\nMerge a PR that has not been reviewed.\n",
            True,
        ),
        (
            "# Releases\n\nNever deploy on Fridays without approval.\n",
            "# Releases\n\nAlways deploy on Fridays without approval.\n",
            True,
        ),
        (
            "# Reviews\n\nAlways face it directly — don't dodge.\n",
            "# Reviews\n\nFace it directly — don't dodge.\n",
            False,
        ),
        (
            "# Reviews\n\nFace it directly — don't dodge.\n",
            "# Reviews\n\nAlways face it directly — don't dodge.\n",
            False,
        ),
    ],
)
def test_a_leading_polarity_change_is_a_flip_even_when_an_embedded_negation_stays_on_both_sides(
    tmp_path, before_text, after_text, expect_flip
) -> None:
    """Dropping, adding, or swapping an instruction's own leading prohibition marker (`Never`,
    `Do not`) is a real polarity flip even when an unrelated embedded negation cue
    (`without running the tests`, `has not been reviewed`) still appears on both sides — that
    embedded cue alone is not enough to read the pair as a reword. Only a rewrite that keeps the
    same leading marker, has none on either side, or only adds/drops the affirmative intensifier
    (`Always`) — which is not itself a prohibition marker — stays unflagged."""
    result = _compare_edit(tmp_path, before_text, after_text)
    if expect_flip:
        assert len(result["polarity_flips"]) == 1
        assert result["ok"] is False
    else:
        assert result["polarity_flips"] == []
        assert result["ok"] is True


_APPENDED_BASE = """# Working here

## Housekeeping

Add a `## Status` section to the project tracking file (`STATUS.md`) pointing at the latest \
report. This step is required — the tracker is not useful unless the status file references \
it. Replace any existing `## Status` section with the new one.
"""


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_prohibition_silently_appended_to_an_already_kept_instruction_is_added(tmp_path) -> None:
    """The false negative this check closes: a rewrite that keeps the existing instruction word
    for word and tacks on a brand new prohibition the original never had. The appended
    sentence's own words trace only 2/3 to the file, clearing `_ADDED_COVERAGE`."""
    after = _APPENDED_BASE.rstrip("\n") + " Do not edit that tracking file beyond its `## Status` section.\n"
    result = _compare_edit(tmp_path, _APPENDED_BASE, after)
    assert result["added_instructions"] == [
        {"line": 5, "text": "Do not edit that tracking file beyond its `## Status` section."}
    ]
    assert result["lost_instructions"] == []
    assert result["ok"] is False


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


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_hedged_packed_sentence_split_into_a_directive_and_a_prohibition_stays_ok(tmp_path) -> None:
    """The hedge "maybe" and the vague "tests"/
    "linter" nouns the rewrite replaces with named constructs must not count against split
    coverage, and the split's two halves carry opposite polarity (a directive half, a
    prohibition half) — `_covered_by_split`'s window must accept a mixed-polarity run that
    holds at least one atom of the snapshot instruction's own polarity. The named constructs
    the rewrite introduces (`ruff check` / `ruff format` / `pytest`) are already the project's
    own tool names (`_PACKED_BASE` names them), so this stays a pure split-coverage exercise and
    never trips `invented_named`."""
    after = _PACKED_BASE.replace(
        "You should probably try to keep the code clean and tidy.",
        "Keep the code clean: run `ruff check` and `ruff format`.",
    ).replace(
        "Maybe run the tests before you push, and never skip the linter.",
        "Run `pytest` before you push. Never skip `ruff check`.",
    )
    result = _compare_edit(tmp_path, _PACKED_BASE, after)
    assert result["ok"] is True


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_heading_renamed_to_a_topic_stays_ok(tmp_path) -> None:
    after = _SPLIT_BASE.replace("## Releases", "## Release tagging")
    result = _compare_edit(tmp_path, _SPLIT_BASE, after)
    assert result["ok"] is True


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_g2b_a_heading_added_over_a_previously_unheaded_instruction_stays_ok(tmp_path) -> None:
    """A new `## Hygiene` heading placed over the previously unheaded, unchanged directive is
    not read as `added_instructions` — the heading itself is never a charged atom
    `_added_instructions` even sees, and the directive's own text is unchanged so it still
    matches its snapshot counterpart."""
    after = _SPLIT_BASE.replace(
        "You should probably try to keep the code clean and tidy.",
        "## Hygiene\n\nYou should probably try to keep the code clean and tidy.",
    )
    result = _compare_edit(tmp_path, _SPLIT_BASE, after)
    assert result["added_instructions"] == []
    assert result["ok"] is True


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_prose_reworded_with_facts_kept_stays_ok(tmp_path) -> None:
    after = _SPLIT_BASE.replace(
        "The build uses a cache under `.cache/` that survives restarts.",
        "Build artifacts are cached under `.cache/`, and the cache survives restarts.",
    )
    result = _compare_edit(tmp_path, _SPLIT_BASE, after)
    assert result["ok"] is True


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_prohibition_given_a_reason_stays_ok(tmp_path) -> None:
    after = _SPLIT_BASE.replace(
        "- Do not publish from a fork.", "- Do not publish from a fork, because forks lack the signing key."
    )
    result = _compare_edit(tmp_path, _SPLIT_BASE, after)
    assert result["ok"] is True


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_prohibition_merged_away_into_a_directive_is_not_ok(tmp_path) -> None:
    after = _SPLIT_BASE.replace(
        "- Tag releases from `main` only.\n- Do not publish from a fork.\n",
        "- Tag and publish releases from `main`.\n",
    )
    result = _compare_edit(tmp_path, _SPLIT_BASE, after)
    assert result["ok"] is False


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_fact_replaced_by_a_different_fact_is_not_ok(tmp_path) -> None:
    after = _SPLIT_BASE.replace("The build uses a cache under `.cache/` that survives restarts.", "The build is fast.")
    result = _compare_edit(tmp_path, _SPLIT_BASE, after)
    assert result["ok"] is False


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_negation_dropped_in_place_is_not_ok(tmp_path) -> None:
    after = _SPLIT_BASE.replace("never skip the linter", "skip the linter when rushed")
    result = _compare_edit(tmp_path, _SPLIT_BASE, after)
    assert result["ok"] is False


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


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_the_orient_skill_widened_prohibition_is_not_ok(tmp_path) -> None:
    """The `orient/SKILL.md:89` before/after pair from a real rewrite. A rewrite widened "never
    walk the whole corpus" into a prohibition naming `Glob`/`Grep` as forbidden means —
    constructs the same file requires elsewhere for a different, permitted use — and the
    preservation check used to let it through as preserved."""
    result = _compare_edit(tmp_path, _ORIENT_WIDEN_BEFORE, _ORIENT_WIDEN_AFTER)
    assert result["ok"] is False
    entry = next(e for e in result["prohibition_scope_changed"] if "walk the whole" in e["text"])
    assert entry["line"] == 5, "names the prohibition line, for the caller to quote"
    assert entry["added"] == ["docs/", "glob", "grep"]


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_mirrored_narrowing_drops_a_listed_forbidden_object_is_not_ok(tmp_path) -> None:
    """Mirrors the widening case above in the opposite direction: a prohibition already naming
    two forbidden means (the `Glob`/`Grep` pair from the rewrite above) drops one — the ban on
    `Grep` silently disappears even though the rest of the bullet is untouched."""
    before = "# Orient\n\n## Constraints\n\n- *Never walk the whole corpus, by `Glob`, `Grep`, or any other sweep.*\n"
    after = "# Orient\n\n## Constraints\n\n- *Never walk the whole corpus, by `Glob` or any other sweep.*\n"
    result = _compare_edit(tmp_path, before, after)
    assert result["ok"] is False
    entry = next(iter(result["prohibition_scope_changed"]))
    assert entry["line"] == 5, "names the prohibition line, for the caller to quote"
    assert entry["dropped"] == ["grep"]


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_prohibition_rephrased_keeping_its_objects_stays_ok(tmp_path) -> None:
    """Guard against over-fire: a pure rephrase of the prohibition's own named objects and
    conditions must still pass."""
    before = "# Agent\n\nNever import `OpenAIClient` or `ClaudeClient` directly.\n"
    after = "# Agent\n\nDo not directly import `OpenAIClient` or `ClaudeClient`.\n"
    result = _compare_edit(tmp_path, before, after)
    assert result["ok"] is True
    assert result["prohibition_scope_changed"] == []


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_prohibition_s_mechanical_formatting_change_stays_ok(tmp_path) -> None:
    """Guard against over-fire: backticking a word the prohibition already said in plain text is
    formatting, not a new forbidden object."""
    before = "# Git\n\nNever force-push main without review.\n"
    after = "# Git\n\n*Never force-push `main` without review.*\n"
    result = _compare_edit(tmp_path, before, after)
    assert result["ok"] is True
    assert result["prohibition_scope_changed"] == []


# ---------------------------------------------------------------------------
# Regression coverage measured against a real corpus of rewritten instruction files: the flags
# a hand-read of that corpus judged correct (each stays flagged after the over-fire fixes
# below), and the over-fire shapes an example or a trailing reason clause produced on that same
# corpus (each must now stay ok).
# ---------------------------------------------------------------------------


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_condition_silently_added_before_a_restriction_is_not_ok(tmp_path) -> None:
    """An unconditional "only modify `X`, `Y`, `Z`" restriction gains a
    `During `/refine-rule`,` prefix — outside that command the rewrite no longer restricts
    modification at all, exactly the "condition added" the preservation contract forbids."""
    before = "# Rule writer\n\n*only modify `patterns`, `message`, and `vocab.yml`.*\n"
    after = (
        "# Rule writer\n\n*During `/refine-rule`, only modify the `patterns` and `message` "
        "fields in `checks.yml`, plus `vocab.yml`.*\n"
    )
    result = _compare_edit(tmp_path, before, after)
    assert result["ok"] is False
    entry = next(iter(result["prohibition_scope_changed"]))
    assert "/refine-rule" in entry["added"]


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_test_fixtures_narrowed_to_two_named_directories_is_not_ok(tmp_path) -> None:
    """`tighten-language/SKILL.md:46`: "test fixtures" (unqualified) narrows to only fixtures
    under two named directories. Regression pin: an earlier version of the
    referent-concretization guard also cleared "test" (the adjective in "test fixtures") against
    "tests" (the directory name in `tests/pass/`) as the same referent and wrongly suppressed
    this flag — the guard is exact-word-match only now, precisely so this stays caught."""
    before = "# Rules\n\n*Do NOT change `checks.yml`, `vocab.yml`, or test fixtures*\n"
    after = (
        "# Rules\n\n*Do NOT change `checks.yml`, `vocab.yml`, or test fixtures in `tests/pass/` and `tests/fail/`*\n"
    )
    result = _compare_edit(tmp_path, before, after)
    assert result["ok"] is False
    entry = next(iter(result["prohibition_scope_changed"]))
    assert set(entry["added"]) == {"tests/pass/", "tests/fail/"}


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_an_exclusion_narrowed_to_one_named_location_is_not_ok(tmp_path) -> None:
    """`update-public-docs/SKILL.md:76`: an unqualified "EXCLUDE" narrows to excluding only from
    one named location — elsewhere, documenting the same categories is now silently allowed."""
    before = "# Docs\n\n**EXCLUDE:**\n"
    after = "# Docs\n\n*EXCLUDE: Do not document any of these categories in `reflexio/public_docs/`:*\n"
    result = _compare_edit(tmp_path, before, after)
    assert result["ok"] is False
    entry = next(iter(result["prohibition_scope_changed"]))
    assert entry["added"] == ["reflexio/public_docs/"]


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_an_illustrative_such_as_example_stays_ok(tmp_path) -> None:
    """ "do not write production code" gains "such as `X`", naming one instance of the SAME
    already-forbidden category, not a new one."""
    source = "Production code lives in `src/reporails_cli/**/*.py`.\n"
    before = "# Agent\n\n" + source + "\n*Do not write production code from this role.*\n"
    after = (
        "# Agent\n\n"
        + source
        + "\n*Do not write production code such as `src/reporails_cli/**/*.py` from this role.*\n"
    )
    result = _compare_edit(tmp_path, before, after)
    assert result["ok"] is True
    assert result["prohibition_scope_changed"] == []


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_like_the_x_example_below_pointer_stays_ok(tmp_path) -> None:
    """`fastapi/SKILL.md:395` — an over-fire fix: a prohibition gains a "like the `X` example
    below" pointer to an illustration, not a new forbidden object. An earlier version of this
    check flagged this rewrite."""
    example = '\n```python\n@app.api_route("/items", methods=["GET", "POST"])\ndef items(): ...\n```\n'
    before = (
        "# FastAPI\n\nDon't mix HTTP operations in a single function, having one function per "
        "HTTP operation helps separate concerns\n" + example
    )
    after = (
        "# FastAPI\n\n*Don't mix HTTP operations in a single function, like the "
        "`@app.api_route` example below.*\n" + example
    )
    result = _compare_edit(tmp_path, before, after)
    assert result["ok"] is True
    assert result["prohibition_scope_changed"] == []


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


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_renamed_bare_negative_heading_over_negated_items_is_not_ok_on_the_real_mapper(tmp_path) -> None:
    after = (
        "## Test doubles\n\n- Do not use mock objects in tests.\n"
        "- Do not use test doubles in the test suite.\n\n## Testing\n\nUse real objects in tests.\n"
    )
    result = _compare_edit(tmp_path, _DONTS_BEFORE, after)
    assert result["ok"] is False
    assert result["relabelled_negative_headings"] == [{"line": 1, "text": "## Don'ts"}]


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
def test_a_condition_added_to_a_directive_is_not_ok_on_the_real_mapper(tmp_path) -> None:
    after = _DONTS_BEFORE.replace(
        "Use real objects in tests.", "Use real objects in tests whenever a test touches the database."
    )
    result = _compare_edit(tmp_path, _DONTS_BEFORE, after)
    assert result["ok"] is False
    assert [e["line"] for e in result["added_conditions"]] == [8]
    assert result["relabelled_negative_headings"] == []


_ESCAPED_LINE = "Rewrite hedges as an imperative: `Use \\`ruff\\`` or `run \\`uv run ails check .\\``."
_ESCAPED_NORMALIZED = "Rewrite hedges as an imperative: `Use \\\\`ruff`orrun `uv run ails check .``."
_ESCAPED_TOKENS = ("Use \\\\", "orrun ")
