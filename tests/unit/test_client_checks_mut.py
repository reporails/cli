"""Mutation-killing behavioral tests for `client_checks`.

Targets survivors in `_check_bold_patterns` (L134, L140), and pins that a charged
heading is left to the heading rule's own check.
"""

from __future__ import annotations


from reporails_cli.core.mapper.annotate import check_specificity
from reporails_cli.core.platform.dto.ruleset import Atom, FileRecord, RulesetMap, RulesetSummary


def _make_map(atoms: list[Atom]) -> RulesetMap:
    return RulesetMap(
        schema_version="1.0.0",
        embedding_model="test",
        generated_at="2026-01-01T00:00:00Z",
        files=(FileRecord(path="test.md", content_hash="sha256:abc"),),
        atoms=tuple(atoms),
        summary=RulesetSummary(n_atoms=len(atoms), n_charged=0, n_neutral=0),
    )


def _atom(
    line: int,
    charge_value: int,
    *,
    kind: str = "excitation",
    position_index: int = 0,
    text: str | None = None,
) -> Atom:
    charge = {-1: "CONSTRAINT", 0: "NEUTRAL", 1: "DIRECTIVE"}[charge_value]
    text = text if text is not None else f"test atom at line {line}"
    return Atom(
        line=line,
        text=text,
        bold_tokens=check_specificity(text)[4],
        kind=kind,
        charge=charge,
        charge_value=charge_value,
        modality="direct",
        specificity="named",
        position_index=position_index,
        file_path="test.md",
    )
