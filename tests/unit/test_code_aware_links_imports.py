"""Links and `@path` imports are read from the markdown parse: code is never a link or an import.

A fenced block (any fence length, tildes, inside a list item, unclosed), an indented code block and a
code span (single or double backtick) hold documentation, not links or imports; a link whose text is
a code span, and a reference definition, are links.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.mechanical.checks_advanced import (
    import_depth,
)
from reporails_cli.core.lint.mechanical.checks_links import (
    check_markdown_link_targets_exist,
    extract_markdown_links,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import ClassifiedFile

_CODE = [
    pytest.param("````\n```\n[a](t.md) @t.md\n```\n````\n", id="longer-fence-with-shorter-fence-inside"),
    pytest.param("~~~\n[a](t.md) @t.md\n~~~\n", id="tilde-fence"),
    pytest.param("see ``[a](t.md)`` and ``@t.md`` here\n", id="double-backtick-span"),
    pytest.param("run `[a](t.md)` and `@t.md` now\n", id="single-backtick-span"),
    pytest.param("para\n\n    [a](t.md) @t.md\n", id="indented-code-block"),
    pytest.param("- item\n  ```\n  [a](t.md) @t.md\n  ```\n", id="fence-inside-list-item"),
    pytest.param("```\n[a](t.md) @t.md\n", id="unclosed-fence"),
    pytest.param("> quoted `[a](t.md)`\n> more `@t.md` text\n", id="spans-in-blockquote"),
    pytest.param("| a | b |\n|---|---|\n| `[a](t.md)` | `@t.md` |\n", id="spans-in-table-cells"),
]


def _classified(root: Path, text: str) -> tuple[Path, list[ClassifiedFile]]:
    (root / "t.md").write_text("# target\n", encoding="utf-8")
    doc = root / "CLAUDE.md"
    doc.write_text(text, encoding="utf-8")
    return doc, [ClassifiedFile(path=doc, file_type="main")]


@pytest.mark.unit
@pytest.mark.subsys_map
@pytest.mark.parametrize("text", _CODE)
def test_import_depth_skips_code(text: str, tmp_path: Path) -> None:
    (tmp_path / "t.md").write_text("@t.md\n")
    _doc, classified = _classified(tmp_path, text)
    assert import_depth(RunContext(), tmp_path, {"max": 0}, classified).passed


def _write_docs(root: Path, *names: str) -> None:
    (root / "docs").mkdir()
    for name in names:
        (root / "docs" / name).write_text("# Doc\n", encoding="utf-8")


def _broken(root: Path, text: str) -> list[str]:
    _doc, classified = _classified(root, text)
    found = extract_markdown_links(RunContext(), root, {}, classified).annotations or {}
    result = check_markdown_link_targets_exist(RunContext(), root, found, classified)
    return [message for _where, message in result.occurrences or []]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_links_to_existing_files_with_unusual_names_are_not_broken(tmp_path: Path) -> None:
    _write_docs(tmp_path, "útmutató.md", "my notes.md", "arch.md")
    text = (
        '[a](docs/útmutató.md)\n[b](<docs/my notes.md>)\n[c](docs/arch.md "Architecture")\n'
        "[d](docs/my%20notes.md)\n[e](docs/arch.md#top)\n[f](docs/missing.md)\n"
    )
    broken = _broken(tmp_path, text)
    assert len(broken) == 1
    assert "docs/missing.md" in broken[0]
