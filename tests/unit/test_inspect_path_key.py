"""Path-filter SEAM for the mapper's per-file loading classification.

`_detect_file_activation` decides whether a rule file is always loaded or loaded only
for matching paths, by reading the frontmatter key the matched file type declares
as its path filter. A Claude rule scoped with `paths:` read as `session_start`
before the key was declared, so these run the real bundled registry and redden
if the key is dropped or read for the wrong agent.
"""

from __future__ import annotations

from pathlib import Path




def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path
