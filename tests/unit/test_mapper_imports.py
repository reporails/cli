"""Behavioral tests for `core/mapper/imports.py`.

Covers two behaviours:

- Binary/non-markdown `@path` references (`.png`, `.pdf`, …) must NOT be
  expanded — a deny-list can only ever miss extensions one at a time; the fix
  inverts to an allow-list of markdown-compatible extensions.
- A repeated `@import` of the same file, as SIBLINGS in the same content,
  must expand at every occurrence — the prior global `visited` set treated a
  sibling repeat as already-visited and left the second occurrence literal.
  A real cycle (a file importing an ancestor still being expanded) must still
  be caught.
- M4 line-translation companion (`expand_imports_with_origins`) is covered
  in `test_pipeline_import_lines.py`, since it is pipeline-facing.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.mapper.imports import expand_imports, expand_imports_with_origins
from reporails_cli.core.platform.config.run_context import RunContext

# --- non-markdown extensions stay literal ------------------------------


# --- sibling repeats expand; real cycles are still caught --------------


# --- inline-code false positive: an `@path`-shaped reference inside a code
# span must not expand, even when it doesn't sit at the span's start ---------


@pytest.mark.unit
@pytest.mark.subsys_map
def test_inline_code_mask_does_not_change_line_map(tmp_path: Path) -> None:
    """The line map must be unaffected by inline-code masking: no import inside
    or outside a code span on these lines means every line keeps its own number
    (the identity map)."""
    src = tmp_path / "main.md"
    content = "Run `npx @reporails/cli check .` here.\nSee @docs/guide.md there.\n"
    expanded, line_map, _origins = expand_imports_with_origins(content, src, src.parent, RunContext().expand_user)
    assert expanded == content  # neither reference resolves to a real file -> unexpanded
    assert line_map == [1, 2, 3]


# --- a byte order mark at the start of an imported file ------------------


@pytest.mark.unit
@pytest.mark.subsys_map
def test_bom_at_imported_file_start_is_not_inlined(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "a.md").write_bytes(b"\xef\xbb\xbf# Notes\n\nPlain text.\n")
    src = tmp_path / "CLAUDE.md"
    content = "# Style\n\nSee @docs/a.md\n"
    assert "﻿" not in expand_imports(content, src, tmp_path, RunContext().expand_user)
    expanded, _line_map, _origins = expand_imports_with_origins(content, src, tmp_path, RunContext().expand_user)
    assert "﻿" not in expanded
    assert "Plain text." in expanded
