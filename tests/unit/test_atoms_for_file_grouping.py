"""`atoms_for_file` reads the map's by-file grouping and returns what a scan of every atom would."""

from __future__ import annotations

import pytest

from reporails_cli.core.lint.content_queries import atoms_for_file
from reporails_cli.core.platform.dto.ruleset import Atom, RulesetMap, norm_file_key


def _atom(line: int, file_path: str) -> Atom:
    return Atom(
        line=line,
        text=f"atom {line}",
        kind="instruction",
        charge="NEUTRAL",
        charge_value=0,
        modality="none",
        specificity="named",
        file_path=file_path,
    )


def _map(atoms: tuple[Atom, ...]) -> RulesetMap:
    return RulesetMap(
        schema_version="1.0.0",
        embedding_model="test",
        generated_at="2026-01-01T00:00:00Z",
        files=(),
        atoms=atoms,
    )


_ATOMS = (
    _atom(1, "./CLAUDE.md"),
    _atom(2, "docs/a.md"),
    _atom(3, "CLAUDE.md"),
    _atom(4, "./docs/a.md"),
    _atom(5, "CLAUDE.md.bak"),
    _atom(6, "./CLAUDE.md"),
)


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize(
    "asked", ["CLAUDE.md", "./CLAUDE.md", "docs/a.md", "./docs/a.md", "CLAUDE.md.bak", "missing.md"]
)
def test_grouped_lookup_equals_the_full_scan_in_atom_order(asked: str) -> None:
    rm = _map(_ATOMS)
    scanned = [a for a in rm.atoms if norm_file_key(a.file_path) == norm_file_key(asked)]
    assert atoms_for_file(rm.atoms_by_file, asked) == scanned


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_one_file_named_dot_led_and_plain_lands_in_one_group() -> None:
    rm = _map(_ATOMS)
    assert [a.line for a in atoms_for_file(rm.atoms_by_file, "CLAUDE.md")] == [1, 3, 6]
    assert [a.line for a in atoms_for_file(rm.atoms_by_file, "./CLAUDE.md")] == [1, 3, 6]
    assert set(rm.atoms_by_file) == {"CLAUDE.md", "docs/a.md", "CLAUDE.md.bak"}


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_a_copy_with_other_atoms_answers_from_its_own_atoms() -> None:
    rm = _map((_atom(1, "a.md"),))
    assert [a.line for a in atoms_for_file(rm.atoms_by_file, "a.md")] == [1]
    copy = rm.model_copy(update={"atoms": (_atom(2, "a.md"), _atom(3, "a.md"))})
    assert [a.line for a in atoms_for_file(copy.atoms_by_file, "a.md")] == [2, 3]
    assert [a.line for a in atoms_for_file(rm.atoms_by_file, "a.md")] == [1]
