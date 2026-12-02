"""Codex file types match the locations the Codex docs name."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.classify import classify_files, load_file_types
from reporails_cli.core.platform.config.run_context import RunContext

SKILL = "---\nname: foo\ndescription: Does foo.\n---\n\n# Foo\n"


def _write(root: Path, rel: str, text: str = "x: 1\n") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _types(project: Path, rels: list[str]) -> dict[str, str]:
    files = [project / r for r in rels]
    classified = classify_files(
        project, files, load_file_types(RunContext().rules().file_type_documents("codex"), "codex"), RunContext()
    )
    return {cf.path.relative_to(project).as_posix(): cf.file_type for cf in classified}
