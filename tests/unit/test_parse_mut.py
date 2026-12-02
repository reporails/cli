"""Mutation-kill tests for core.mapper.parse internals.

Each test feeds an input whose correct output a specific injected operator bug
would change (a wrong structural verdict, a dropped scope flag, a miscounted
reindex, a broken quote/paren mask, a mis-merged charge sign), so the assertion
reddens when that bug returns.
"""

from __future__ import annotations

import ast

import pytest

from reporails_cli.core.mapper import charge_floors, embedded_markers, fence_atoms
from reporails_cli.core.mapper import parse as p
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.ruleset import Atom


def _atom(text: str, *, kind: str = "excitation", fmt: str = "prose", cv: int = 0, charge: str = "NEUTRAL") -> Atom:
    return Atom(
        line=1,
        text=text,
        kind=kind,
        charge=charge,
        charge_value=cv,
        modality="none",
        specificity="abstract",
        plain_text=text,
        format=fmt,
        rule="p0",
    )


# ── _is_structural (L139, L154) ──────────────────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_map
def test_non_verb_bold_definition_is_structural() -> None:
    """A `**Term**: desc` whose term is NOT a verb stays a structural definition
    (kills L139 `m and group in verbs` -> `or`, which would un-defn every label)."""
    assert charge_floors._is_structural("**Widget**: a small reusable UI element") is True


@pytest.mark.unit
@pytest.mark.subsys_map
def test_only_a_whole_line_quotation_is_structural() -> None:
    # A line that IS a quotation stays neutral; a line that merely opens with a quoted
    # term and carries on is running text and keeps its charge.
    assert charge_floors._is_structural('"Never push to main."') is True
    assert charge_floors._is_structural("\u201cNever push to main.\u201d") is True
    assert charge_floors._is_structural('"Feature creep" is a known failure mode; flag it early.') is False


@pytest.mark.unit
@pytest.mark.subsys_map
def test_pipe_reference_line_is_structural() -> None:
    """A prose line shaped like a code|desc table row is structural
    (kills L154 `or pipe_ref` -> `and`)."""
    assert charge_floors._is_structural("`build` | the build command", "prose") is True


# ── _classify_content scope flag (L171, L175) ────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_map
def test_structural_classification_is_not_scope_conditional() -> None:
    """A structural atom returns scope_conditional=False (kills L171 False->True)."""
    result = charge_floors._classify_content(
        "**Widget**: a small reusable UI element", "Widget: a small reusable UI element", "prose"
    )
    assert result == ("NEUTRAL", 0, "none", "structural", False)


@pytest.mark.unit
@pytest.mark.subsys_map
def test_third_person_classification_is_not_scope_conditional() -> None:
    """A 3rd-person atom returns scope_conditional=False (kills L175 False->True)."""
    result = charge_floors._classify_content("Triggers the build workflow", "Triggers the build workflow", "prose")
    assert result == ("NEUTRAL", 0, "none", "third_person", False)


# ── _drop_contentless_atoms reindex (L213) ───────────────────────────


# ── _ast_is_trivial / _fence_parses_as_code (L259, L265, L283) ───────


@pytest.mark.unit
@pytest.mark.subsys_map
def test_empty_module_is_trivial() -> None:
    """An empty parsed module is trivial (kills L259 True->False)."""
    assert fence_atoms._ast_is_trivial(ast.parse("")) is True


@pytest.mark.unit
@pytest.mark.subsys_map
def test_bare_name_module_is_trivial() -> None:
    """A bare-name expression module is trivial (kills L265 True->False)."""
    assert fence_atoms._ast_is_trivial(ast.parse("config")) is True


@pytest.mark.unit
@pytest.mark.subsys_map
def test_json_body_parses_as_code() -> None:
    """A JSON object body is recognised as code (kills the json-branch True->False)."""
    assert fence_atoms._fence_parses_as_code('{"a": 1}') is True


@pytest.mark.unit
@pytest.mark.subsys_map
def test_toml_body_parses_as_code() -> None:
    """A TOML-only body (not valid JSON) is recognised as code (kills L283 True->False)."""
    assert fence_atoms._fence_parses_as_code('key = "value"') is True


# ── fence directive routing (L311, L331, L495) ───────────────────────


@pytest.mark.unit
@pytest.mark.subsys_map
def test_neutral_text_fence_stays_one_block() -> None:
    """A text fence with no charged line stays a single neutral block, not one atom
    per line (kills L311 `not entries or not any(...)` -> `and`)."""
    content = (
        "```text\n"
        "this is just some descriptive text here and there\n"
        "another plain descriptive line of words present\n"
        "```\n"
    )
    atoms = p.tokenize(content, RunContext().home().cache_dir)
    assert len(atoms) == 1
    assert atoms[0].format == "code_block"


# ── _build_scope_mask (L649, L654, L656, L661) ───────────────────────


# ── _segment_structure_aware (L1091) ─────────────────────────────────


# ── _scan_charged_for_compound_markers (L1269) ───────────────────────


@pytest.mark.unit
@pytest.mark.subsys_map
def test_charged_atom_is_scanned_for_opposite_markers() -> None:
    """A charged atom is scanned for opposite-direction markers (kills L1269 `==` -> `!=`,
    which would skip every charged atom)."""
    atom = _atom("mention it but never delete it", cv=1, charge="DIRECTIVE")
    embedded_markers._scan_charged_for_compound_markers([atom])
    assert atom.embedded_charge_markers == ["constraint:never"]


# ── whole-fence atom line must account for frontmatter offset ───


# ── a neutral whole-fence block must not be promoted to AMBIGUOUS ───


@pytest.mark.unit
@pytest.mark.subsys_map
def test_neutral_shell_fence_stays_neutral_not_ambiguous() -> None:
    content = "```\nmake -C build all\nset -euo pipefail\ndo ./deploy.sh\n```\n"
    atoms = p.tokenize(content, RunContext().home().cache_dir)
    assert len(atoms) == 1
    assert atoms[0].format == "code_block"
    assert atoms[0].charge == "NEUTRAL"


# ── an indented (4-space) code block must yield a neutral atom ───


# ── integration: a real rule file's yaml/markdown fences must not be
# gutted by the body-YAML blanker ───


# ── code spans and fence bodies are read from the markdown parse ──────


@pytest.mark.unit
@pytest.mark.subsys_map
def test_command_reference_led_by_a_double_backtick_span_is_structural() -> None:
    """A command reference opens with a code span however many backticks delimit it."""
    assert charge_floors._is_structural("``git commit -m `x` `` - the commit command") is True
    assert charge_floors._is_structural("``make test`` | the test command", "prose") is True


@pytest.mark.unit
@pytest.mark.subsys_map
def test_unmatched_backtick_is_not_a_version_note() -> None:
    """A lone backtick before a digit is text, not a code span holding a version."""
    assert charge_floors._is_structural("`3 files must be kept in sync") is False
    assert charge_floors._is_structural("`3.10` or later") is True
    assert charge_floors._is_structural("~3.10 is required") is True


@pytest.mark.unit
@pytest.mark.subsys_map
def test_fence_is_markdown_sample_reads_atx_headings_from_the_parse() -> None:
    assert fence_atoms._fence_is_markdown_sample("## Audit: {agent}\n\nfindings\n") is True
    assert fence_atoms._fence_is_markdown_sample("title\n---\nbody\n") is False
    assert fence_atoms._fence_is_markdown_sample("    # indented comment\n") is False
    assert fence_atoms._fence_is_markdown_sample("#hashtag\n") is False


@pytest.mark.unit
@pytest.mark.subsys_map
def test_classify_strip_unwraps_double_backtick_spans_and_keeps_unmatched_backticks() -> None:
    from reporails_cli.core.mapper.classify import _strip_md_for_classify

    assert _strip_md_for_classify("Use ``a`b`` and `c` now") == "Use a`b and c now"
    assert _strip_md_for_classify("a ` stray backtick") == "a ` stray backtick"


def _line_of(atoms: list[Atom], needle: str) -> int:
    return next(a.line for a in atoms if needle in a.text)
