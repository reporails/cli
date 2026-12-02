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
    frontmatter_valid_glob,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import ClassifiedFile
from tests.unit.run_args import with_run_exclusions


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


class TestFrontmatterValidGlobAnchoring:
    """Path globs read from the project root and walk only the folder they name."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_double_star_prefix_matches_at_any_depth(self, tmp_path: Path) -> None:
        (tmp_path / "rules").mkdir()
        (tmp_path / "rules" / "r.md").write_text("---\npaths: '**/src/**/*.ts'\n---\nbody\n")
        (tmp_path / "packages" / "web" / "src").mkdir(parents=True)
        (tmp_path / "packages" / "web" / "src" / "a.ts").write_text("x\n")
        assert frontmatter_valid_glob(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"path": "rules", "require_matches": True}), []
        ).passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_glob_over_a_symlinked_folder_is_not_dead(self, tmp_path: Path) -> None:
        (tmp_path / ".agents" / "skills" / "foo").mkdir(parents=True)
        (tmp_path / ".agents" / "skills" / "foo" / "SKILL.md").write_text("# foo\n")
        (tmp_path / ".claude" / "rules").mkdir(parents=True)
        try:
            (tmp_path / ".claude" / "skills").symlink_to(Path("..") / ".agents" / "skills", target_is_directory=True)
        except OSError:
            pytest.skip("symlinks cannot be created here")
        (tmp_path / ".claude" / "rules" / "r.md").write_text("---\npaths: .claude/skills/**\n---\nbody\n")
        args = {"path": ".claude/rules", "require_matches": True}
        assert frontmatter_valid_glob(RunContext(), tmp_path, with_run_exclusions(tmp_path, args), []).passed

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_excluded_folder_files_do_not_satisfy_a_glob(self, tmp_path: Path) -> None:
        (tmp_path / "rules").mkdir()
        (tmp_path / "rules" / "r.md").write_text("---\npaths: '**/*.ts'\n---\nbody\n")
        (tmp_path / "node_modules" / "p").mkdir(parents=True)
        (tmp_path / "node_modules" / "p" / "a.ts").write_text("x\n")
        assert not frontmatter_valid_glob(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"path": "rules", "require_matches": True}), []
        ).passed
