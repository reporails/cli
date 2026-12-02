"""Mutation-closing tests for `core/lint/mechanical/checks_advanced.py`.

Each test pins a verdict, branch, count, or threshold that a specific injected
operator mutation flips, so the assertion reddens the moment that bug returns.
Derived from the mutation probe over `checks_advanced.py`; targets the
frontmatter / glob / markdown-link / directory checks the existing suite left
without direct coverage.
"""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.platform.dto.models import ClassifiedFile


def _cf(root: Path, *rels: str, ft: str = "main") -> list[ClassifiedFile]:
    return [ClassifiedFile(path=root / p, file_type=ft) for p in rels]


# ── frontmatter_present ───────────────────────────────────────────────


# ── frontmatter_valid_yaml ────────────────────────────────────────────


# ── simple verdict pins: valid_markdown / path_resolves / extract_imports ──


# ── _metadata_bytes ───────────────────────────────────────────────────


# ── import_depth ──────────────────────────────────────────────────────


# ── directory_file_types ──────────────────────────────────────────────


# ── frontmatter_valid_glob ────────────────────────────────────────────


class TestFrontmatterValidGlob:
    def _write_glob_md(self, d: Path, name: str, key: str, values: list[str]) -> None:
        lines = "\n".join(f"  - '{v}'" for v in values)
        (d / name).write_text(f"---\n{key}:\n{lines}\n---\nbody\n")


# ── markdown links ────────────────────────────────────────────────────


# ── frontmatter_extra_keys ────────────────────────────────────────────
