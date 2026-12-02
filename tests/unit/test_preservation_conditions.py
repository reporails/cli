"""`added_conditions`: a matched instruction is listed only when its conditional rewrite brings a
content word the author's own line does not have."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from reporails_cli.core.heal.preservation import compare, take_snapshot
from reporails_cli.core.heal.preservation.conditions import added_conditions
from reporails_cli.core.mapper.classify_lexicon import CONDITION_OPENERS
from reporails_cli.core.platform.adapters.project_environment import LocalProjectEnvironment
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.heal import Pair, Snapshot, SnapshotAtom
from reporails_cli.core.platform.dto.ruleset import AtomSlots
from tests.unit.test_preservation import _atom


def _listed(
    original_line: list[SnapshotAtom], rewrite_text: str, *, index: int = 0, slots: AtomSlots | None = None
) -> bool:
    """Whether `original_line[index]` is listed when it matches a conditional rewrite; `slots` are
    the spans the mapper records on the rewrite (the real atom always carries them)."""
    sa = original_line[index]
    words = rewrite_text.split()
    # The scope the mapper decodes for a condition that follows its clause: from the opener to the end.
    opener = next((i for i, w in enumerate(words) if i and w.lower().strip(".,") in CONDITION_OPENERS), None)
    slots = slots or (
        None
        if opener is None
        else AtomSlots(predicate_span=(0, 1), object_span=(1, opener), scope_span=(opener, len(words)))
    )
    match = SimpleNamespace(
        line=sa.line,
        text=rewrite_text,
        plain_text=rewrite_text,
        named_tokens=(),
        scope_conditional=True,
        slots=slots,
    )
    return bool(added_conditions(original_line, {id(sa): match}))


_ROWS = [
    # (name, original, rewrite, listed)
    ("split in two lines", "Run `pytest` and `ruff check` before every commit.",
     "Run `pytest` before every commit.\n\nRun `ruff check` before every commit.", False),
    ("prior to", "Run `pytest` and `ruff check` prior to opening a pull request.",
     "Before opening a pull request, run `pytest` and `ruff check`.", False),
    ("in case", "Restore the backup in case the build fails.", "If the build fails, restore the backup.", False),
    ("every time", "Regenerate the client every time `openapi.yaml` changes.",
     "Regenerate the client whenever `openapi.yaml` changes.", False),
    ("as soon as", "Run the seed script as soon as the migration lands.",
     "Run the seed script once the migration lands.", False),
    ("whenever added", "Use real objects in tests.",
     "Use real objects in tests whenever a test touches the database.", True),
    ("before each commit added", "Use real objects in tests.",
     "Use real objects in tests before each commit on this branch.", True),
    ("if file is python added", "Format the code.", "If the file is Python, format the code.", True),
]  # fmt: skip


@pytest.mark.subsys_server
@pytest.mark.integration
@pytest.mark.requires_model
@pytest.mark.parametrize(("name", "original", "rewrite", "listed"), _ROWS, ids=[r[0] for r in _ROWS])
def test_added_conditions_on_the_real_mapper(tmp_path, name: str, original: str, rewrite: str, listed: bool) -> None:
    from reporails_cli.core.mapper.pipeline import map_ruleset
    from tests.fake_models import no_models

    target = tmp_path / "CLAUDE.md"
    before_text, after_text = f"# Agent\n\n{original}\n", f"# Agent\n\n{rewrite}\n"
    target.write_text(before_text, encoding="utf-8")
    before_map = map_ruleset(RunContext(), [target], models=no_models(), root=tmp_path, cache_dir=None)
    snap = take_snapshot(str(target), before_text, before_map, 5.0)
    assert isinstance(snap, Snapshot)
    target.write_text(after_text, encoding="utf-8")
    after_map = map_ruleset(RunContext(), [target], models=no_models(), root=tmp_path, cache_dir=None)
    result = compare(snap, after_map, after_text, 5.0, environment=LocalProjectEnvironment(tmp_path))
    assert bool(result["added_conditions"]) is listed


def _hedge_pair(old_text: str, new_text: str, new_modality: str = "absolute") -> Pair:
    old = _atom(3, old_text, 1, modality="hedged")
    new = SimpleNamespace(line=3, text=new_text, plain_text=new_text, modality=new_modality, slots=None)
    return Pair(old, new, old_text, new_text)


@pytest.mark.integration
@pytest.mark.subsys_server
@pytest.mark.requires_model
@pytest.mark.parametrize(
    ("original", "rewrite", "ok"),
    [
        ("Before writing prd.json, verify the stories.", "Before writing `prd.json`, verify the stories.", True),
        (
            "- Prefer EAFP (try/except) over LBYL (if/then check) for high-level logic (file access)",
            "- Use EAFP (`try`/`except`) instead of LBYL (`if`/then check) for high-level logic (file access)",
            True,
        ),
        (
            "Only use on trusted machines and close Chrome when done.",
            "Only use remote debugging on trusted machines and close Chrome when done.",
            True,
        ),
        ("Only use on trusted machines.", "Only use on any machine.", False),
        ("Run all tests except integration tests.", "Run all tests except slow integration tests.", False),
        ("Wrap file reads in `try`/`except`.", "Wrap file reads in try/except.", True),
        ("Only run unit tests.", "Run unit tests.", False),
        ("If the build fails and the branch is main, stop.", "If it fails, stop.", False),
        ("If in CI, run lint.", "Run lint.", False),
        (
            "Check the tool list for the `reporails` MCP `explain` tool first (its name ends in `reporails__explain`).",
            "Check the tool list for the `reporails` MCP `explain` tool first (its name ends in `reporails__explain`).",
            True,
        ),
        (
            "Check the tool list for the `reporails` MCP `explain` tool first (its name ends in `reporails__explain`).",
            "Check the tool list for the `reporails` MCP `explain` tool first"
            " (its name ends in `reporails__explain`) in `src/`.",
            False,
        ),
    ],
)
def test_condition_verdicts_on_the_real_mapper(tmp_path, original: str, rewrite: str, ok: bool) -> None:
    from tests.unit.test_preservation import _compare_edit

    assert _compare_edit(tmp_path, f"# Agent\n\n{original}\n", f"# Agent\n\n{rewrite}\n")["ok"] is ok


@pytest.mark.subsys_map
@pytest.mark.integration
@pytest.mark.requires_model
def test_whole_line_quotation_maps_as_one_neutral_atom(tmp_path) -> None:
    from reporails_cli.core.mapper.pipeline import map_ruleset
    from tests.fake_models import no_models

    quote = (
        '"Answer every question: each answer states its source. Quote every figure, date, name; '
        'round one only when the reader asks for it. Add no preamble and speculate on nothing."'
    )
    target = tmp_path / "CLAUDE.md"
    target.write_text(f"# T\n\n## Contract\n\n{quote}\n\nRun `pytest` before every commit in this repository.\n")
    mapped = map_ruleset(RunContext(), [target], models=no_models(), root=tmp_path, cache_dir=None)
    on_line = [a for a in mapped.atoms if a.line == 5]
    assert len(on_line) == 1
    assert on_line[0].charge_value == 0


_QUOTE_LINE = (
    '"Answer every question: each answer states its source. Quote every figure, date, name; '
    'round one only when the reader asks for it. Add no preamble and speculate on nothing."'
)


@pytest.mark.subsys_map
@pytest.mark.integration
@pytest.mark.requires_model
def test_whole_line_quotation_maps_as_one_neutral_atom_structure_aware(tmp_path) -> None:
    from reporails_cli.core.mapper.pipeline import map_ruleset
    from reporails_cli.core.mapper.prose_split import SEGMENTATION_STRUCTURE_AWARE
    from tests.fake_models import no_models

    target = tmp_path / "CLAUDE.md"
    target.write_text(f"# T\n\n## Contract\n\n{_QUOTE_LINE}\n\nRun `pytest` before every commit in this repository.\n")
    mapped = map_ruleset(
        RunContext(),
        [target],
        models=no_models(),
        root=tmp_path,
        cache_dir=None,
        segmentation=SEGMENTATION_STRUCTURE_AWARE,
    )
    on_line = [a for a in mapped.atoms if a.line == 5]
    assert len(on_line) == 1
    assert on_line[0].charge_value == 0
