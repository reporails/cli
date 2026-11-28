"""Unit tests for the 0.5.10 lint-pipeline scope correctness fixes.

Covers:
- `extract_markdown_links` in `core/lint/mechanical/checks_advanced.py` —
  `[text](path)` inside backticks must not surface as a real link.
- `_resolve_glob_targets` in `core/lint/mechanical/checks.py` — `args.path`
  globs must honor `.ails/config.yml: exclude_dirs`.
- `_classified_display` in `core/lint/mechanical/runner.py` — files the
  classifier marked `precedence: user` serialize with a `~/<rel>` prefix
  when rooted under the user's home; classifier output is the source of
  truth, not path-prefix heuristics.
- `_first_classified_path` in `core/lint/mechanical/runner.py` — must skip
  user-scope and managed-scope files so project-wide findings don't
  misattribute to `~/.claude/CLAUDE.md`.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from reporails_cli.core.discovery.exclusions import load_run_exclusions
from reporails_cli.core.lint.mechanical.checks import (
    _resolve_glob_targets,
    get_target_files,
)
from reporails_cli.core.lint.mechanical.checks_links import (
    extract_markdown_links,
)
from reporails_cli.core.lint.mechanical.runner import (
    _classified_display,
    _first_classified_path,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.models import ClassifiedFile
from tests.unit.run_args import with_run_exclusions

# ── links inside code ─────────────────────────────────────────────────


class TestLinksInsideCode:
    """`[x](y)` inside backticks isn't a link."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_extract_markdown_links_skips_code_spans(self, tmp_path: Path) -> None:
        # End-to-end: extractor must not annotate links found inside code spans.
        f = tmp_path / "README.md"
        f.write_text("Describes link syntax: `[text](path)` is documentation.\n\nReal link: [target](exists.md)\n")
        (tmp_path / "exists.md").write_text("# placeholder\n")
        cf = ClassifiedFile(path=f, file_type="main", properties={})
        result = extract_markdown_links(
            RunContext(), tmp_path, with_run_exclusions(tmp_path, {"path": "**/*.md"}), [cf]
        )
        assert result.passed
        ann = (result.annotations or {}).get("discovered_markdown_links", [])
        # Only the real link survives; the in-backtick example is gone.
        targets = [a.split("::")[1] for a in ann]
        assert "path" not in targets
        assert "exists.md" in targets


# ── _resolve_glob_targets exclude_dirs ────────────────────────────────


class TestResolveGlobExcludeDirs:
    """Glob targets respect `.ails/config.yml: exclude_dirs`."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_excluded_dir_filtered(self, tmp_path: Path) -> None:
        # Project with a kept file and an excluded one
        (tmp_path / "CLAUDE.md").write_text("# root\n")
        excl_dir = tmp_path / "vendor"
        excl_dir.mkdir()
        (excl_dir / "stub.md").write_text("# vendor\n")
        # Write minimal .ails/config.yml excluding `vendor`
        (tmp_path / ".ails").mkdir()
        (tmp_path / ".ails" / "config.yml").write_text("exclude_dirs:\n  - vendor\n")

        results = _resolve_glob_targets(
            "**/*.md", tmp_path, load_run_exclusions(RunContext().project_config(tmp_path), tmp_path)
        )
        names = {p.name for p in results}
        assert "CLAUDE.md" in names
        assert "stub.md" not in names

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_config_no_exclude(self, tmp_path: Path) -> None:
        # No `.ails/config.yml` — every .md file under root surfaces.
        (tmp_path / "CLAUDE.md").write_text("# root\n")
        sub = tmp_path / "deep"
        sub.mkdir()
        (sub / "nested.md").write_text("# nested\n")

        results = _resolve_glob_targets(
            "**/*.md", tmp_path, load_run_exclusions(RunContext().project_config(tmp_path), tmp_path)
        )
        names = {p.name for p in results}
        assert {"CLAUDE.md", "nested.md"} <= names


# ── get_target_files intersection with classified_files ──────────────


class TestGetTargetFilesNarrowing:
    """`args.path` globs are intersected with `classified_files`.

    Regression: targeted `ails check agent:lead` ran broken-link
    extraction against every `.md` in the project because `path: "**/*.md"`
    bypassed the narrowed classified set, then attributed the cross-file
    finding to the agent's file.
    """

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_path_glob_intersects_classified_files(self, tmp_path: Path) -> None:
        (tmp_path / "CLAUDE.md").write_text("# root\n")
        other = tmp_path / "other.md"
        other.write_text("# other\n")

        # Caller narrowed classified_files to other.md only — CLAUDE.md must
        # drop out of the glob result even though the `**/*.md` pattern matches it.
        cf = ClassifiedFile(path=other, file_type="generic", properties={})
        result = get_target_files(with_run_exclusions(tmp_path, {"path": "**/*.md"}), [cf], tmp_path)
        assert result == [other]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_narrowing_drops_cross_file_link_source(self, tmp_path: Path) -> None:
        # Regression: a broken link in `CLAUDE.md` must not surface under
        # `agent:<name>` focus. With classified narrowed to the agent file,
        # the `**/*.md` glob path resolves to a list that excludes CLAUDE.md,
        # so extract_markdown_links yields no annotations and the rule passes.
        (tmp_path / "CLAUDE.md").write_text("[broken](missing/path.md)\n")
        lead = tmp_path / "lead.md"
        lead.write_text("# clean lead\n")

        cf = ClassifiedFile(path=lead, file_type="agents", properties={})
        result = get_target_files(with_run_exclusions(tmp_path, {"path": "**/*.md"}), [cf], tmp_path)
        assert result == [lead]
        assert tmp_path / "CLAUDE.md" not in result

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_path_glob_unaffected_when_classified_empty(self, tmp_path: Path) -> None:
        # Fixture harness path: no classified context → glob result returned as-is.
        (tmp_path / "CLAUDE.md").write_text("# root\n")
        (tmp_path / "other.md").write_text("# other\n")

        result = get_target_files(with_run_exclusions(tmp_path, {"path": "**/*.md"}), [], tmp_path)
        names = {p.name for p in result}
        assert {"CLAUDE.md", "other.md"} <= names

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_whole_project_classified_keeps_all_md_instruction_files(self, tmp_path: Path) -> None:
        # Whole-project mode: classified covers every instruction file; the
        # intersection should be a no-op for in-scope files and drop the rest.
        claude_md = tmp_path / "CLAUDE.md"
        claude_md.write_text("# root\n")
        notes = tmp_path / "docs" / "notes.md"
        notes.parent.mkdir()
        notes.write_text("# notes\n")

        # Only CLAUDE.md is an instruction file; docs/notes.md isn't classified.
        cf = ClassifiedFile(path=claude_md, file_type="main", properties={})
        result = get_target_files(with_run_exclusions(tmp_path, {"path": "**/*.md"}), [cf], tmp_path)
        assert result == [claude_md]


# ── _classified_display ───────────────────────────────────────────────


class TestClassifiedDisplay:
    """User-scope rendering is gated on classifier `precedence`, not path-prefix."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_project_scope_under_root_relative(self, tmp_path: Path) -> None:
        path = tmp_path / "CLAUDE.md"
        cf = ClassifiedFile(
            path=path,
            file_type="main",
            properties={"precedence": "project"},
        )
        assert _classified_display(cf, RunContext().home().anchors(tmp_path)) == "CLAUDE.md"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_user_precedence_outside_root_uses_tilde(self, tmp_path: Path) -> None:
        path = Path.home() / ".claude" / "CLAUDE.md"
        cf = ClassifiedFile(
            path=path,
            file_type="main",
            properties={"precedence": "user"},
        )
        assert _classified_display(cf, RunContext().home().anchors(tmp_path)) == "~/.claude/CLAUDE.md"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_unknown_precedence_outside_root_falls_back_to_basename(self, tmp_path: Path) -> None:
        # Path lives under HOME but classifier didn't mark it user-scope —
        # don't synthesize a `~/` prefix; fall back to basename.
        path = Path.home() / "some-other-file.md"
        cf = ClassifiedFile(path=path, file_type="main", properties={})
        assert _classified_display(cf, RunContext().home().anchors(tmp_path)) == "some-other-file.md"


# ── _first_classified_path ────────────────────────────────────────────


class TestFirstClassifiedPath:
    """Project-scope preference for project-wide rule attribution."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_project_scope_main_returned(self, tmp_path: Path) -> None:
        project_main = tmp_path / "CLAUDE.md"
        project_main.write_text("# project\n")
        cf = ClassifiedFile(path=project_main, file_type="main", properties={})
        result = _first_classified_path([cf], RunContext().home().anchors(tmp_path), "main")
        assert result == "CLAUDE.md"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_user_scope_main_skipped_when_no_project_match(self, tmp_path: Path) -> None:
        # User-scope path lives under ~/.claude/ — not under tmp_path.
        user_main = Path.home() / ".claude" / "CLAUDE.md"
        cf = ClassifiedFile(path=user_main, file_type="main", properties={})
        result = _first_classified_path([cf], RunContext().home().anchors(tmp_path), "main")
        assert result is None

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_project_preferred_over_user(self, tmp_path: Path) -> None:
        project_main = tmp_path / "CLAUDE.md"
        project_main.write_text("# project\n")
        user_main = Path.home() / ".claude" / "CLAUDE.md"
        cfs = [
            ClassifiedFile(path=user_main, file_type="main", properties={}),
            ClassifiedFile(path=project_main, file_type="main", properties={}),
        ]
        result = _first_classified_path(cfs, RunContext().home().anchors(tmp_path), "main")
        assert result == "CLAUDE.md"

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    def test_no_match_returns_none(self, tmp_path: Path) -> None:
        cf = ClassifiedFile(
            path=tmp_path / "x.md",
            file_type="skills",
            properties={},
        )
        result = _first_classified_path([cf], RunContext().home().anchors(tmp_path), "main")
        assert result is None


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_glob_targets_skip_the_built_in_excludes_and_local_config_excludes(tmp_path: Path) -> None:
    for folder in ("build", "drafts", "docs"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "note.md").write_text("# note\n")
    (tmp_path / ".ails").mkdir()
    (tmp_path / ".ails" / "config.local.yml").write_text("exclude_dirs:\n  - drafts\n")
    found = {
        p.relative_to(tmp_path).as_posix()
        for p in _resolve_glob_targets(
            "**/*.md", tmp_path, load_run_exclusions(RunContext().project_config(tmp_path), tmp_path)
        )
    }
    assert found == {"docs/note.md"}


# ── symlinked instruction file ────────────────────────────────────────


def _atk_shape(root: Path) -> Path:
    real = root / ".github" / "copilot-instructions.md"
    real.parent.mkdir(parents=True)
    real.write_text("# Copilot\n\nSee [guide](../docs/missing-guide.md).\n")
    link = root / "docs" / "copy.md"
    link.parent.mkdir()
    link.symlink_to(Path("..") / ".github" / "copilot-instructions.md")
    return real


class TestSymlinkedInstructionFile:
    """A symlink to a classified file adds no target and no link annotation of its own."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks require admin on Windows")
    def test_one_target_per_resolved_file_under_classified_name(self, tmp_path: Path) -> None:
        real = _atk_shape(tmp_path)
        cf = ClassifiedFile(path=real, file_type="main", properties={})
        args = with_run_exclusions(tmp_path, {"path": "**/*.md"})
        assert get_target_files(args, [cf], tmp_path) == [real]

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks require admin on Windows")
    def test_link_annotated_once_under_classified_file(self, tmp_path: Path) -> None:
        real = _atk_shape(tmp_path)
        cf = ClassifiedFile(path=real, file_type="main", properties={})
        args = with_run_exclusions(tmp_path, {"path": "**/*.md"})
        result = extract_markdown_links(RunContext(), tmp_path, args, [cf])
        ann = (result.annotations or {}).get("discovered_markdown_links", [])
        assert [a.split("::")[0] for a in ann] == [".github/copilot-instructions.md"]


class TestTwoClassifiedNamesOneFile:
    """Two classified names for one resolved file select the name the run uses elsewhere."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks require admin on Windows")
    @pytest.mark.parametrize("order", [(0, 1), (1, 0)])
    def test_selected_name_is_the_run_name(self, tmp_path: Path, order: tuple[int, int]) -> None:
        real = tmp_path / ".claude" / "rules" / "style.md"
        real.parent.mkdir(parents=True)
        real.write_text("---\napplyTo: '**/*.py'\n---\n# Style\n")
        alias = tmp_path / ".github" / "instructions" / "style.instructions.md"
        alias.parent.mkdir(parents=True)
        alias.symlink_to(Path("../..") / ".claude" / "rules" / "style.md")
        names = [real, alias]
        files = [ClassifiedFile(path=names[i], file_type="scoped_rule", properties={}) for i in order]
        args = with_run_exclusions(tmp_path, {"path": "**/*.md"})
        assert get_target_files(args, files, tmp_path) == [real]


class TestGlobFindingUnderRunName:
    """An unresolved frontmatter glob is reported under the run's name for the file, once."""

    @pytest.mark.unit
    @pytest.mark.subsys_lint
    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks require admin on Windows")
    def test_unresolved_glob_located_under_classified_name(self, tmp_path: Path) -> None:
        from reporails_cli.core.lint.mechanical.checks_advanced import frontmatter_valid_glob

        real = tmp_path / ".claude" / "rules" / "style.md"
        real.parent.mkdir(parents=True)
        real.write_text("---\napplyTo: 'zz/**/*.go'\n---\n# Style\n")
        alias = tmp_path / ".github" / "instructions" / "style.instructions.md"
        alias.parent.mkdir(parents=True)
        alias.symlink_to(Path("../..") / ".claude" / "rules" / "style.md")
        cf = ClassifiedFile(path=real, file_type="scoped_rule", properties={})
        args = with_run_exclusions(tmp_path, {"path": ".github/instructions", "require_matches": True, "lenient": True})
        result = frontmatter_valid_glob(RunContext(), tmp_path, args, [cf])
        assert [loc.split(":")[0] for loc, _ in result.occurrences or []] == [".claude/rules/style.md"]
