"""Regression tests for two 0.5.12 fixes lacking a natural home: strict-exit
path-form alignment and the `exclude_files` re-filter on the `@import` link-walk.
"""

from __future__ import annotations

from dataclasses import dataclass




@dataclass
class _Finding:
    file: str


@dataclass
class _Result:
    findings: tuple[_Finding, ...]
