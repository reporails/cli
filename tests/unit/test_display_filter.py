"""Regression tests for `filter_result_to_paths` path normalization.

Capability targets like `ails check memories` resolve to out-of-tree paths
(`~/.claude/...`). The result filter must normalize its key set the same way
finding paths are normalized, or every out-of-tree finding is dropped and the
command reports "No findings" despite real diagnostics.
"""

from __future__ import annotations

from types import SimpleNamespace




def _atom(file_path: str, charge: int, ambiguous: bool = False) -> SimpleNamespace:
    return SimpleNamespace(file_path=file_path, charge_value=charge, ambiguous=ambiguous)
