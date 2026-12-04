"""The one parsed-source cache of the architecture tests.

Every architecture module that walks `src/reporails_cli` reads its trees through `parse_tree`, so a worker
holds one parse of each file (about 100 MB for the package) however many modules scan it.
"""

from __future__ import annotations

import ast
from functools import cache
from pathlib import Path


@cache
def _parse_cached(path: Path, mtime_ns: int) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"))


def parse_tree(path: Path) -> ast.Module:
    """The parsed module at `path`, re-read when the file changes."""
    return _parse_cached(path, path.stat().st_mtime_ns)
