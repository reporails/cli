"""Glob matching sees the filesystem fresh on every run, works from a relative root, and
reports a looping symlink only from the walkers that own that report."""

from __future__ import annotations

from pathlib import Path




def _looping_symlink(root: Path) -> None:
    (root / "a.md").symlink_to("a.md")
