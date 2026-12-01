"""The records a cache sweep and a cache removal hold."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class SweepUnit:
    """The files of one sweep unit: the newest modification time among them, their total size and their paths."""

    mtime: float = 0.0
    size: int = 0
    files: list[Path] = field(default_factory=list)


@dataclass(frozen=True)
class Removal:
    """What removing one stored path did: the bytes freed and a one-line message for each entry left."""

    path: Path
    freed: int
    left: tuple[str, ...]
