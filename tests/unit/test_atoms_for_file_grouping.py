"""`atoms_for_file` reads the map's by-file grouping and returns what a scan of every atom would."""

from __future__ import annotations


from reporails_cli.core.platform.dto.ruleset import Atom, RulesetMap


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
