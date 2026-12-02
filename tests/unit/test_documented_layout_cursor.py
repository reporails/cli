"""Cursor file types match the locations Cursor's own docs say it loads."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.classify import classify_files, load_file_types
from reporails_cli.core.platform.config.run_context import RunContext


def _write(root: Path, rel: str, text: str = "# Notes\n\nRun `make test`.\n") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _types(root: Path, rels: list[str]) -> dict[str, str | None]:
    paths = [_write(root, rel) for rel in rels]
    classified = classify_files(
        root, paths, load_file_types(RunContext().rules().file_type_documents("cursor"), "cursor"), RunContext()
    )
    return {c.path.relative_to(root).as_posix(): c.file_type for c in classified}
