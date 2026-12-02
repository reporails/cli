"""Behavioral tests for import line mapping: atom `line` after an `@import` must be the
importing file's OWN source line, not the import-EXPANDED line.

`pipeline._classify_file` expands imports, tokenizes the expanded content, and
translates every fresh atom's `line` back to source-file
coordinates via `imports.expand_imports_with_origins` — BEFORE the per-file
cache `put`, so a cache hit and a cold tokenize agree.
"""

from __future__ import annotations

from pathlib import Path




def _write_fixture(tmp_path: Path) -> Path:
    (tmp_path / "b.md").write_text(
        "Imported line one.\nImported line two.\nImported line three.",
        encoding="utf-8",
    )
    main = tmp_path / "main.md"
    main.write_text(
        "Setup step one.\n"
        "Setup step two.\n"
        "Setup step three.\n"
        "Setup step four.\n"
        "Setup step five.\n"
        "@b.md\n"
        "Never skip the final step.\n",
        encoding="utf-8",
    )
    return main


# --- expand_imports_with_origins: the line-map primitive ------------------


# --- pipeline._classify_file: end-to-end atom.line translation -------------
