"""Boundary-aware topic split of over-merged atoms.

Splits atoms the granularity audit flagged `over_merged` at clause boundaries,
re-classifying and re-embedding each sub-atom and marking the shared-sentence
join. Tested with a stub encoder (no detector) so no ONNX model is required.
"""

from __future__ import annotations

import numpy as np

from reporails_cli.core.platform.dto.ruleset import Atom


def _atom(text: str, *, over_merged: bool, kind: str = "excitation", file_path: str = "/x/CLAUDE.md") -> Atom:
    return Atom(
        line=1,
        text=text,
        kind=kind,
        charge="IMPERATIVE",
        charge_value=1,
        modality="imperative",
        specificity="abstract",
        plain_text=text,
        over_merged=over_merged,
        file_path=file_path,
    )


class _StubEncoder:
    def encode(self, texts: list[str]) -> np.ndarray:
        # One deterministic unit vector per text; content-independent is fine —
        # the split does not re-decide over_merged, it acts on the flag.
        return np.vstack([np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32) for _ in texts])
