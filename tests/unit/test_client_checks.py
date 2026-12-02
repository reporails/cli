"""Tests for core/client_checks.py — D-level checks."""

from __future__ import annotations

import pytest

from reporails_cli.core.lint.client_checks import _check_unformatted_code, run_client_checks
from reporails_cli.core.platform.dto.ruleset import Atom, AtomSlots, FileRecord, RulesetMap, RulesetSummary


def _make_map(atoms: list[Atom]) -> RulesetMap:
    """Build a minimal RulesetMap from atoms."""
    return RulesetMap(
        schema_version="1.0.0",
        embedding_model="test",
        generated_at="2026-01-01T00:00:00Z",
        files=(FileRecord(path="test.md", content_hash="sha256:abc"),),
        atoms=tuple(atoms),
        summary=RulesetSummary(n_atoms=len(atoms), n_charged=0, n_neutral=0),
    )


def _atom(line: int, charge_value: int, position_index: int = 0, **kwargs: object) -> Atom:
    """Build a minimal Atom for testing."""
    charge = {-1: "CONSTRAINT", 0: "NEUTRAL", 1: "DIRECTIVE"}[charge_value]
    return Atom(
        line=line,
        text=kwargs.get("text", f"test atom at line {line}"),  # type: ignore[arg-type]
        kind="excitation",
        charge=charge,
        charge_value=charge_value,
        modality="direct",
        specificity="named",
        position_index=position_index,
        file_path="test.md",
        **{k: v for k, v in kwargs.items() if k != "text"},  # type: ignore[arg-type]
    )


def _scoped_atom(line: int, charge_value: int, text: str, condition_words: int) -> Atom:
    """A conditional atom as the charge path reads it: its condition is the first `condition_words` words."""
    return _atom(
        line,
        charge_value,
        text=text,
        scope_conditional=True,
        plain_text=text,
        slots=AtomSlots(scope_span=(0, condition_words)),
    )


class TestLibraryNameInProse:
    """A library or web-API name in prose is a finding only when the file backticks it elsewhere."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.parametrize(("name", "known"), [("FastAPI", "fastapi"), ("WebSocket", "WebSocket")])
    def test_a_name_backticked_elsewhere_in_the_file_draws_the_finding(self, name: str, known: str) -> None:
        text = f"The service is built with {name} for streaming."
        atoms = [_atom(1, +1, text=text, unformatted_code=[known]), _atom(5, +1, named_tokens=[name])]
        findings = _check_unformatted_code(atoms, "a.md", [text])
        assert [f.message.split("'")[1] for f in findings] == [name]


class TestBroadScope:
    """The broad-conditional-scope check reads `scope_conditional`.

    It was unreachable while every atom shipped `scope_conditional=False`; with the
    flag derived again, the term match has to be a WORD match — `sql` inside
    `postgresql` is not a broad scope term.
    """

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_broad_term_inside_a_longer_word_is_not_flagged(self) -> None:
        atoms = [
            _scoped_atom(10, +1, "If postgresql is unreachable, cache the request.", 4),
        ]
        findings = [f for f in run_client_checks(_make_map(atoms).atoms_by_file) if f.rule == "CORE:C:0060"]
        assert findings == [], [f.message for f in findings]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_unconditional_atom_is_never_scope_checked(self) -> None:
        atoms = [_atom(10, +1, text="When any edit lands, re-run the check.", scope_conditional=False)]
        findings = [f for f in run_client_checks(_make_map(atoms).atoms_by_file) if f.rule == "CORE:C:0060"]
        assert findings == []


class TestBroadScopeReadsNoObjectRestriction:
    """A restricting word the mapper records inside the object (`only the staging database`)
    limits what the instruction acts on; it is no conditional scope."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_a_restrictor_inside_the_object_is_no_broad_scope(self) -> None:
        text = "Use only the staging database,"
        slots = AtomSlots(predicate_span=(0, 2), object_span=(1, 5))
        atoms = [_atom(10, -1, text=text, scope_conditional=True, plain_text=text, slots=slots)]
        findings = [f for f in run_client_checks(_make_map(atoms).atoms_by_file) if f.rule == "CORE:C:0060"]
        assert findings == [], [f.message for f in findings]


class TestBroadScopeWordingsRestrictedToOpposition:
    """The scope check fires on outside systems (external services, third-party
    integrations, dependencies, database or SQL code) and stays quiet on the
    universal `editing any file`."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_editing_any_file_does_not_fire(self) -> None:
        # The universal case — too broad to carry any scope signal.
        atoms = [_scoped_atom(10, +1, "When editing any file, keep the header intact.", 4)]
        findings = [f for f in run_client_checks(_make_map(atoms).atoms_by_file) if f.rule == "CORE:C:0060"]
        assert findings == [], [f.message for f in findings]
