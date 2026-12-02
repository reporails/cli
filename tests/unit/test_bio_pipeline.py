"""Charge stage — stage routing + real-model smoke.

The ``map_ruleset`` charge-stage routing is tested with a stubbed applier so no
ONNX model is required. Real-model smoke tests skip when the artifacts are not
bundled.
"""

from __future__ import annotations

import pytest

from reporails_cli.core.mapper import bio_pipeline, pipeline
from reporails_cli.core.mapper.parse import tokenize
from reporails_cli.core.mapper.pipeline import _apply_charge_stage
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.mapping import AtomTuple, Span
from reporails_cli.core.platform.dto.ruleset import Atom
from tests.fake_models import no_models


def _atom(text: str, *, kind: str = "excitation", fmt: str = "prose", file_path: str = "a.md") -> Atom:
    atom = Atom(
        line=1,
        text=text,
        kind=kind,
        charge="NEUTRAL",
        charge_value=0,
        modality="none",
        specificity="abstract",
        plain_text=text,
        format=fmt,
        rule="p0_neutral",
    )
    atom.file_path = file_path
    return atom


@pytest.mark.unit
@pytest.mark.subsys_map
def test_charge_stage_rebuilds_fresh_files_only(monkeypatch: pytest.MonkeyPatch) -> None:
    cached = _atom("Cached prose.", file_path="cached.md")
    fresh = _atom("Never commit to main.", file_path="fresh.md")
    replacement = _atom("Never commit to main.", file_path="fresh.md")
    replacement.charge, replacement.charge_value, replacement.stage = "CONSTRAINT", -1, "multislot"
    monkeypatch.setattr(pipeline, "multislot_available", lambda _run: True)
    # The charge stage batches every fresh file's decode in one call; the stub
    # returns one rebuilt group per input group (only the fresh group is passed).
    monkeypatch.setattr(pipeline, "apply_multislot_groups", lambda groups, *a, **k: [[replacement] for _ in groups])

    all_atoms, fresh_out = _apply_charge_stage([cached, fresh], [fresh], no_models(), RunContext())
    assert all_atoms == [cached, replacement]
    assert fresh_out == [replacement]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_charge_stage_noops_when_graphs_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    # No charge-classifier graphs bundled -> the stage is a no-op; atoms keep their lexical charge.
    monkeypatch.setattr(pipeline, "multislot_available", lambda _run: False)
    fresh = _atom("Use pytest.")
    all_atoms, fresh_out = _apply_charge_stage([fresh], [fresh], no_models(), RunContext())
    assert all_atoms == [fresh]
    assert fresh_out == [fresh]


# ── named-ness survives the multislot rebuild ─────────────────────────────
# The multislot stage decodes every sentence from the parent's AST-clean
# `plain_text` (no formatting markers), so a span atom rebuilt from it must
# re-derive its specificity from the PARENT's formatted text projected onto
# the span — else every backticked name in a production map reads `abstract`
# (the defect: `CORE:C:0042` fired on fully backticked lines and could
# never be cleared by naming).


def _multislot_neutral_stub(monkeypatch: pytest.MonkeyPatch) -> None:
    """Route every sentence through the multislot rebuild as one neutral frame."""
    monkeypatch.setattr(bio_pipeline, "multislot_available", lambda _run: True)
    monkeypatch.setattr(bio_pipeline, "_decode_logits_batch", lambda texts, models, run: [None] * len(texts))


def _rebuilt(md: str, monkeypatch: pytest.MonkeyPatch) -> list[Atom]:
    _multislot_neutral_stub(monkeypatch)
    return bio_pipeline.apply_multislot(tokenize(md, RunContext().home().cache_dir), no_models(), RunContext())


@pytest.mark.unit
@pytest.mark.subsys_map
def test_multislot_unformatted_code_excludes_backticked_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    # A code-shaped token INSIDE a code span is named, not "unformatted"; a bare
    # one outside stays unformatted — the same rule the legacy per-sentence path
    # applies to the formatted text.
    md = "Edit `formatters/mcp.py` and then run pytest.py to confirm."
    edit, run = _rebuilt(md, monkeypatch)
    assert (edit.text, run.text) == ("Edit `formatters/mcp.py`", "and then run pytest.py to confirm.")
    assert (edit.named_tokens, edit.unformatted_code, edit.specificity) == (["formatters/mcp.py"], [], "named")
    assert run.named_tokens == []
    assert run.unformatted_code == ["pytest", "pytest.py"]  # parity with check_specificity on the formatted text


# ── table cell-edge fold-back ───────────────────────────────────
# A table row is one joined line; a charge-run boundary that lands exactly on the
# `" | "` cell join must not orphan a bare label (`Deploy |`) from its neighbour.


def _empty_span() -> Span:
    return Span("", 0.0, None)


def _tuple(polarity: int, text: str, *, subject: Span | None = None) -> AtomTuple:
    empty = _empty_span()
    return AtomTuple(polarity, "direct" if polarity else "none", subject or empty, empty, empty, empty, text)


@pytest.mark.unit
@pytest.mark.subsys_map
def test_merge_cell_edge_frames_folds_bare_label_into_neighbour() -> None:
    frames = [_tuple(-1, "Deploy |"), _tuple(-1, "Never deploy on Friday")]
    merged = bio_pipeline._merge_cell_edge_frames(frames)
    assert len(merged) == 1
    assert merged[0].text == "Deploy | Never deploy on Friday"
    assert not merged[0].text.rstrip().endswith("|")
    assert merged[0].polarity == -1


@pytest.mark.unit
@pytest.mark.subsys_map
def test_merge_cell_edge_frames_rebases_neighbour_span_offset() -> None:
    right_subject = Span("it", 0.9, (0, 1))
    frames = [_tuple(-1, "Deploy |"), _tuple(-1, "Never deploy on Friday", subject=right_subject)]
    merged = bio_pipeline._merge_cell_edge_frames(frames)
    (atom,) = merged
    # "Deploy |" is 2 words, so the neighbour's own (0, 1) offset rebases to (2, 3).
    assert atom.subject.offset == (2, 3)


@pytest.mark.unit
@pytest.mark.subsys_map
def test_merge_cell_edge_frames_leaves_non_edge_frames_alone() -> None:
    frames = [_tuple(1, "Always run tests."), _tuple(-1, "Never skip linting.")]
    merged = bio_pipeline._merge_cell_edge_frames(frames)
    assert merged == frames


def _action(start: int, end: int) -> Span:
    return Span("act", 0.9, (start, end))


# ── conditional-frame wiring (scope_conditional) ─────────────────────────────
# The head decodes a `scope` slot; `Atom.scope_conditional` is what two paid-surface
# checks read (`has_branching_steps`, `_check_broad_scope`) and what the wire's `sc`
# field carries. It must be DERIVED from that decode, not hardcoded off.


# ── `No <complement>` prohibition vs `No <noun>` status ──────────────────────
# A terse prohibition carries a complement (`No hardcoded secrets in code`); a status
# line is a bare noun phrase (`No open issues.`). The head scores both as plain
# statements, so the deterministic discriminator has to floor the prohibition back.


# ── `<Label>: see <ref>` cross-reference ─────────────────────────────────────


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.requires_model
def test_labelled_see_reference_keeps_a_riding_prohibition() -> None:
    text = "Knowledge: see the runbook, and never commit a credential."
    atoms = bio_pipeline.apply_multislot(list(tokenize(text, RunContext().home().cache_dir)), no_models(), RunContext())
    assert any(a.charge_value == -1 for a in atoms), [(a.text, a.charge, a.charge_value) for a in atoms]
