"""Mutation-killing behavioral tests for `mechanical/checks.py`.

Targets survivors in `frontmatter_key`
(L233, L237), `line_count` below-min + read-error (L277, L282), and
`byte_size` below-min (L302).
"""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.platform.dto.models import ClassifiedFile


def _cf(root: Path, *rel_paths: str, file_type: str = "main") -> list[ClassifiedFile]:
    return [ClassifiedFile(path=root / p, file_type=file_type) for p in rel_paths]
