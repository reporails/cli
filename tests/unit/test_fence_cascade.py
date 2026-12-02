"""Fence-handling cascade in the atomizer.

A fence whose tag declares code, or whose untagged body parses as JSON / TOML /
Python, stays a single neutral `code_block` atom. A text or untagged fence whose
lines carry an instruction is read line-by-line so the instruction is scored; a
text fence with no instruction stays a neutral block.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.mapper.parse import tokenize
from reporails_cli.core.platform.config.run_context import RunContext


def _fence_atoms(atoms):
    return [a for a in atoms if a.format == "code_block"]


def _charges(atoms):
    return [a.charge for a in _fence_atoms(atoms)]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_untagged_directive_is_atomized_and_charged() -> None:
    md = "```\nDo not skim the file.\nAlways read it in full.\n```\n"
    charges = _charges(tokenize(md, RunContext().home().cache_dir))
    assert "CONSTRAINT" in charges
    assert "DIRECTIVE" in charges
    assert "NEUTRAL" not in charges


@pytest.mark.unit
@pytest.mark.subsys_map
def test_text_tagged_prohibition_is_charged() -> None:
    md = "```text\nNever commit secrets to the repo.\n```\n"
    atoms = _fence_atoms(tokenize(md, RunContext().home().cache_dir))
    assert [a.charge for a in atoms] == ["CONSTRAINT"]
    assert atoms[0].charge_value < 0


@pytest.mark.unit
@pytest.mark.subsys_map
def test_untagged_plain_prose_stays_neutral_block() -> None:
    md = "```\nThis is just an example output line here.\n```\n"
    assert _charges(tokenize(md, RunContext().home().cache_dir)) == ["NEUTRAL"]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_fenced_directive_keeps_code_block_format() -> None:
    # A recovered fenced instruction stays flagged as fenced, so downstream
    # amplitude keeps the container in view rather than seeing bare prose.
    md = "```\nDo not delete the config.\n```\n"
    atoms = _fence_atoms(tokenize(md, RunContext().home().cache_dir))
    assert atoms and all(a.format == "code_block" for a in atoms)
    assert atoms[0].charge == "CONSTRAINT"


# ── emphasis-wrapped fenced prohibition is scored, not neutralized ─────────
# The gate and the emitted atom must classify a fenced line identically, off a
# markdown-STRIPPED plain form, so an emphasis-wrapped fenced prohibition (`**never** …`) scores
# CONSTRAINT on every bold/italic/backtick-wrapped fence.


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.parametrize(
    "body",
    [
        "**never** touch the production database",
        "*never* commit secrets to the repository",
        "`never` run the migration against prod",
        "**do not** skip the review step here",
    ],
)
def test_emphasis_wrapped_fenced_prohibition_is_charged(body: str) -> None:
    md = f"```\n{body}\n```\n"
    atoms = _fence_atoms(tokenize(md, RunContext().home().cache_dir))
    assert [a.charge for a in atoms] == ["CONSTRAINT"]
    assert atoms[0].charge_value == -1


@pytest.mark.unit
@pytest.mark.subsys_map
def test_fenced_atom_plain_text_is_markdown_stripped() -> None:
    # The display `text` keeps the literal fenced markdown; the `plain_text` fed
    # to classify/embed is stripped, so `**never**` classifies as the word it is.
    md = "```\n**never** touch prod\n```\n"
    atom = _fence_atoms(tokenize(md, RunContext().home().cache_dir))[0]
    assert atom.text == "**never** touch prod"
    assert atom.plain_text == "never touch prod"


# ── an explicit ```markdown / ```md tag is a demo surface, not a directive ─


@pytest.mark.unit
@pytest.mark.subsys_map
def test_untagged_and_text_fenced_directive_still_scored() -> None:
    # Coverage preserved: the dominant untagged case and a `text`-tagged directive
    # still score, so tightening `markdown`/`md` drops no real coverage.
    for md in [
        "```\nNever commit secrets to the repository.\n```\n",
        "```text\nNever commit secrets to the repository.\n```\n",
    ]:
        assert _charges(tokenize(md, RunContext().home().cache_dir)) == ["CONSTRAINT"]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_untagged_text_fence_with_a_directive_is_still_read() -> None:
    # The shell gate must not swallow the channel-2 case: prose in an untagged fence.
    md = "```\nNever commit secrets to the repository.\nAlways run the tests first.\n```\n"
    fenced = [a for a in tokenize(md, RunContext().home().cache_dir) if a.format == "code_block"]
    assert len(fenced) == 2
    assert {a.charge for a in fenced} != {"NEUTRAL"}


@pytest.mark.unit
@pytest.mark.subsys_map
def test_lowercase_imperative_fence_is_not_swallowed_as_shell() -> None:
    # `do not …` / `make sure …` open with words that are ALSO shell commands (`do`,
    # `make`), but as prose directives they carry no shell co-signal (no flag / path /
    # var / EOL loop keyword). The fence must be read line-by-line and scored, not
    # misclassified as a shell block and silently dropped from scoring.
    md = "```\ndo not edit CLAUDE.md directly\nmake sure every file is named\n```\n"
    fenced = [a for a in tokenize(md, RunContext().home().cache_dir) if a.format == "code_block"]
    assert len(fenced) == 2
    assert {a.charge for a in fenced} != {"NEUTRAL"}


@pytest.mark.unit
@pytest.mark.subsys_map
def test_shell_gate_ignores_spaced_pipe_in_table_and_prose() -> None:
    # REGRESSION: a ' | ' spaced pipe (every markdown table row, and prose) must not
    # signal a shell line — otherwise a fenced table matched _SHELL_LINE_RE on every row and the
    # whole fence was read as a neutral shell block, silencing every directive in it.
    from reporails_cli.core.mapper.fence_atoms import _fence_looks_like_shell

    assert _fence_looks_like_shell("| Always commit | before push |\n| Never force | to main |") is False
    assert _fence_looks_like_shell("Use the A | B pattern here") is False
    # A real piped command still reads as shell (via its leading command word / operators).
    assert _fence_looks_like_shell("cat run.sh | grep x\nfor f in *; do echo $f; done") is True
