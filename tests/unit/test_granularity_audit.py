"""Granularity audit — flag over-merged multi-clause atoms.

The load-bearing logic — split an atom into clauses, embed them, flag the atom
when its clauses span unrelated topics — is tested with a stub encoder so no ONNX
model is required. A real-embedder test skips when the model is not bundled.
"""

from __future__ import annotations

import numpy as np

from reporails_cli.core.platform.dto.ruleset import Atom


def _atom(text: str, *, kind: str = "excitation") -> Atom:
    return Atom(
        line=1,
        text=text,
        kind=kind,
        charge="IMPERATIVE",
        charge_value=1,
        modality="imperative",
        specificity="abstract",
        plain_text=text,
    )


class _StubEncoder:
    """Returns an L2-normalized vector per text from a fixed mapping."""

    def __init__(self, vectors: dict[str, list[float]]) -> None:
        self._vectors = vectors

    def encode(self, texts: list[str]) -> np.ndarray:
        rows = []
        for t in texts:
            v = np.asarray(self._vectors[t], dtype=np.float32)
            rows.append(v / (float(np.linalg.norm(v)) or 1.0))
        return np.vstack(rows)


class _ExplodingEncoder:
    """Any `.encode()` call fails the test — used to assert zero embed calls."""

    def encode(self, texts: list[str]) -> np.ndarray:  # pragma: no cover - should never run
        raise AssertionError(f"encoder.encode() called with {texts!r}; expected zero calls")
