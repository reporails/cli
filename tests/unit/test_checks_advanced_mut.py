"""Mutation-closing tests for `core/lint/mechanical/checks_advanced.py`.

Each test pins a verdict, branch, count, or threshold that a specific injected
operator mutation flips, so the assertion reddens the moment that bug returns.
Derived from the mutation probe over `checks_advanced.py`; targets the
frontmatter / glob / markdown-link / directory checks the existing suite left
without direct coverage.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.mechanical.checks_advanced import (
    _metadata_bytes,
)
from reporails_cli.core.lint.mechanical.checks_links import (
    _is_external_link,
)
from reporails_cli.core.platform.dto.models import ClassifiedFile


def _cf(root: Path, *rels: str, ft: str = "main") -> list[ClassifiedFile]:
    return [ClassifiedFile(path=root / p, file_type=ft) for p in rels]


# ── frontmatter_present ───────────────────────────────────────────────


# ── frontmatter_valid_yaml ────────────────────────────────────────────


# ── simple verdict pins: valid_markdown / path_resolves / extract_imports ──


# ── _metadata_bytes ───────────────────────────────────────────────────


class TestMetadataBytes:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_unterminated_frontmatter_returns_zero(self, tmp_path: Path) -> None:
        # startswith('---') is True but there is NO closing '---'. The `or` short-circuit
        # must return 0; the `and` mutation parses the partial body and returns >0.
        p = tmp_path / "SKILL.md"
        p.write_text("---\nname: x\ndescription: y\n")
        assert _metadata_bytes(p) == 0  # kills L172 or -> and


# ── import_depth ──────────────────────────────────────────────────────


# ── directory_file_types ──────────────────────────────────────────────


# ── frontmatter_valid_glob ────────────────────────────────────────────


# ── markdown links ────────────────────────────────────────────────────


class TestMarkdownLinks:
    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_is_external_link_mailto(self) -> None:
        # No "://" present — the `or` must still classify mailto as external;
        # the `and` mutation drops it to internal.
        assert _is_external_link("mailto:a@b.com") is True  # kills L458 or -> and


# ── frontmatter_extra_keys ────────────────────────────────────────────
