"""Mutation-closing tests for `core/mapper/granularity.py`.

The audit reads an atom's embedding text as `plain_text or text` — the raw
`text` is the fallback when `plain_text` (the AST-stripped field) is empty. A
stub encoder keeps these model-free.
"""

from __future__ import annotations

import numpy as np

from reporails_cli.core.platform.dto.ruleset import Atom


def _atom_text_only(text: str) -> Atom:
    """Atom whose stripped `plain_text` is empty, so `text` is the only source."""
    return Atom(
        line=1,
        text=text,
        kind="excitation",
        charge="IMPERATIVE",
        charge_value=1,
        modality="imperative",
        specificity="abstract",
        plain_text="",
    )


class _StubEncoder:
    def __init__(self, vectors: dict[str, list[float]]) -> None:
        self._vectors = vectors

    def encode(self, texts: list[str]) -> np.ndarray:
        rows = []
        for t in texts:
            v = np.asarray(self._vectors[t], dtype=np.float32)
            rows.append(v / (float(np.linalg.norm(v)) or 1.0))
        return np.vstack(rows)
