"""The shared sweep: units dropped by age, total size or count, oldest first."""

from __future__ import annotations

import os
from pathlib import Path



NOW = 1_000_000.0
DAY = 86400.0


def _file(folder: Path, name: str, age_s: float, size: int = 1) -> Path:
    path = folder / name
    path.write_bytes(b"x" * size)
    os.utime(path, (NOW - age_s, NOW - age_s))
    return path


def _names(folder: Path) -> set[str]:
    return {p.name for p in folder.iterdir()}
