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

from pathlib import Path



# ── links inside code ─────────────────────────────────────────────────


# ── _resolve_glob_targets exclude_dirs ────────────────────────────────


# ── get_target_files intersection with classified_files ──────────────


# ── _classified_display ───────────────────────────────────────────────


# ── _first_classified_path ────────────────────────────────────────────


# ── symlinked instruction file ────────────────────────────────────────


def _atk_shape(root: Path) -> Path:
    real = root / ".github" / "copilot-instructions.md"
    real.parent.mkdir(parents=True)
    real.write_text("# Copilot\n\nSee [guide](../docs/missing-guide.md).\n")
    link = root / "docs" / "copy.md"
    link.parent.mkdir()
    link.symlink_to(Path("..") / ".github" / "copilot-instructions.md")
    return real
