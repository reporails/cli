"""Mutation-closing test for `core/mapper/split_topic.py`."""

from __future__ import annotations

import numpy as np



class _StubEncoder:
    def encode(self, texts: list[str]) -> np.ndarray:
        return np.vstack([np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32) for _ in texts])
