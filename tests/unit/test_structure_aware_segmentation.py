"""Format-aware segmentation routing in the atomizer (structure-aware mode).

Prose splits into whole sentences; list/numbered items stay whole; the mode is
opt-in; the default keeps each paragraph line and list item whole.
"""

from __future__ import annotations




def _texts(atoms, fmt: str) -> list[str]:
    return [a.text for a in atoms if a.format == fmt and a.kind != "heading"]
