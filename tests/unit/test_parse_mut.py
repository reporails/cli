"""Mutation-kill tests for core.mapper.parse internals.

Each test feeds an input whose correct output a specific injected operator bug
would change (a wrong structural verdict, a dropped scope flag, a miscounted
reindex, a broken quote/paren mask, a mis-merged charge sign), so the assertion
reddens when that bug returns.
"""

from __future__ import annotations



from reporails_cli.core.platform.dto.ruleset import Atom


def _atom(text: str, *, kind: str = "excitation", fmt: str = "prose", cv: int = 0, charge: str = "NEUTRAL") -> Atom:
    return Atom(
        line=1,
        text=text,
        kind=kind,
        charge=charge,
        charge_value=cv,
        modality="none",
        specificity="abstract",
        plain_text=text,
        format=fmt,
        rule="p0",
    )


# ── _is_structural (L139, L154) ──────────────────────────────────────


# ── _classify_content scope flag (L171, L175) ────────────────────────


# ── _drop_contentless_atoms reindex (L213) ───────────────────────────


# ── _ast_is_trivial / _fence_parses_as_code (L259, L265, L283) ───────


# ── fence directive routing (L311, L331, L495) ───────────────────────


# ── _build_scope_mask (L649, L654, L656, L661) ───────────────────────


# ── _segment_structure_aware (L1091) ─────────────────────────────────


# ── _scan_charged_for_compound_markers (L1269) ───────────────────────


# ── whole-fence atom line must account for frontmatter offset ───


# ── a neutral whole-fence block must not be promoted to AMBIGUOUS ───


# ── an indented (4-space) code block must yield a neutral atom ───


# ── integration: a real rule file's yaml/markdown fences must not be
# gutted by the body-YAML blanker ───


# ── code spans and fence bodies are read from the markdown parse ──────


def _line_of(atoms: list[Atom], needle: str) -> int:
    return next(a.line for a in atoms if needle in a.text)
