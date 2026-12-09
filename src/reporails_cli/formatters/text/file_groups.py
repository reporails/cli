"""File grouping for text output: which card group a file belongs to, and the per-file indexes
(hints, regimes, aliases) the cards read."""

from __future__ import annotations

import fnmatch
from collections import Counter
from collections.abc import Callable, Iterable
from pathlib import Path

from reporails_cli.core.classify.generic_type import GENERIC_TYPE_NAME, REFERENCED_TYPE_NAME
from reporails_cli.core.discovery.file_aliases import compute_same_dir_content_aliases
from reporails_cli.core.platform.dto.classify import STANDALONE_TYPE_NAME
from reporails_cli.core.platform.dto.diagnostics import SEVERITY_RANK, FileAnalysis, FindingItem, Hint
from reporails_cli.core.platform.dto.discovery import AgentSurfaceTables
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.core.platform.utils.utils import path_key
from reporails_cli.formatters.text.display_constants import (
    FILE_PANEL_ORDER,
    GROUP_COUNT_LABELS,
    RECLASSIFIABLE_PATH_TAGS,
    path_tag,
    standalone_paths,
)
from reporails_cli.formatters.triage import Regime, classify_regime


def group_key(
    tables: AgentSurfaceTables,
    filepath: str,
    ft: dict[str, str],
    anchors: PathAnchors,
    *,
    skill_of: dict[str, str] | None,
) -> str:
    """File-group key for a path: `skills` for a file inside a skill folder first, then `imported` /
    `referenced` / `standalone` by classifier type, else the path-based tag (a `SKILL.md` outside every skill
    folder is a plain file whenever a skill lookup exists).

    The path-based tag is corrected for two shapes a path-only, Claude-shaped classifier cannot see on its own:
    an agent whose main file sits one fixed directory deep (Copilot) reads as `nested` and goes to `main`, and a
    path-scoped rule surface named or extended differently from Claude's own (`.github/instructions/*.instructions.md`,
    Cursor's `.mdc`) matches nothing and falls back to `file` and goes to `rules`. Both are re-keyed from every
    agent's own bundled config."""

    norm = path_key(filepath, anchors)
    if skill_of is not None and norm in skill_of:
        return "skills"
    file_type = ft.get(norm, "")
    if file_type == GENERIC_TYPE_NAME:
        return "imported"
    if file_type in (REFERENCED_TYPE_NAME, STANDALONE_TYPE_NAME):
        return file_type
    tag = path_tag(tables, filepath, skill_of, norm).split(":")[0]
    if tag in RECLASSIFIABLE_PATH_TAGS and norm.lstrip("/") in tables.main_literal_paths:
        return "main"
    if tag == "file":
        parts = Path(norm).parts
        if tables.rule_dir_names & set(parts) and any(
            fnmatch.fnmatchcase(Path(norm).name, g) for g in tables.rule_filename_globs
        ):
            return "rules"
    return tag


def file_type_summary(
    tables: AgentSurfaceTables,
    filepaths: set[str],
    skill_of: dict[str, str] | None,
    file_types: dict[str, str],
    anchors: PathAnchors,
) -> str:
    """Build a compact group breakdown like '1 main, 8 rules, 3 skills' for the Scope line: each file counts under
    its `group_key`, in `FILE_PANEL_ORDER`, so it names a file the way the sections do; a skill folder counts once."""
    counts: Counter[str] = Counter()
    seen: set[str] = set()
    for fp in filepaths:
        item = (skill_of or {}).get(fp, fp)
        if item in seen:
            continue
        seen.add(item)
        counts[group_key(tables, fp, file_types, anchors, skill_of=skill_of)] += 1

    parts = []
    for key in FILE_PANEL_ORDER:
        n = counts.get(key, 0)
        if n > 0:
            one, many = GROUP_COUNT_LABELS[key]
            parts.append(f"{n} {many if n > 1 else one}")
    return ", ".join(parts)


def build_file_groups(
    tables: AgentSurfaceTables,
    findings: tuple[FindingItem, ...],
    anchors: PathAnchors,
    *,
    file_type_by_path: dict[str, str] | None = None,
    skill_of: dict[str, str] | None = None,
    aliases_by_file: dict[str, list[str]] | None = None,
) -> dict[str, list[tuple[str, list[FindingItem]]]]:
    """Group findings by file type, sorted worst-first within each group.

    A file that is an alias of another (`aliases_by_file`) has no card of its own: its findings
    join the canonical file's card, a finding both carry (same line, rule and message) once.

    Generic-scanned files route by classifier `file_type`: `@`-import (`generic`) → the
    `imported` group, markdown-link (`referenced`) → the `referenced` group. Everything else
    falls back to the path-based `classify_file` tag; a file inside a skill folder (`skill_of`)
    goes to the `skills` group.

    A named file no agent loads (`standalone`) is listed whether or not it has findings: the run
    names it, so its card is never absent.
    """
    ft = file_type_by_path or {}
    by_file = _findings_by_file(findings, anchors, ft, aliases_by_file)

    groups: dict[str, list[tuple[str, list[FindingItem]]]] = {}
    for filepath, file_findings in by_file.items():
        if filepath in (".", ".:0"):
            continue
        key = group_key(tables, filepath, ft, anchors, skill_of=skill_of)
        groups.setdefault(key, []).append((filepath, file_findings))

    for group_files in groups.values():
        group_files.sort(key=lambda x: (min((SEVERITY_RANK.get(f.severity, 9) for f in x[1]), default=9), -len(x[1])))

    return groups


def _findings_by_file(
    findings: tuple[FindingItem, ...],
    anchors: PathAnchors,
    ft: dict[str, str],
    aliases_by_file: dict[str, list[str]] | None,
) -> dict[str, list[FindingItem]]:
    """Findings keyed by file, alias files folded into their canonical file, and every standalone file present."""
    by_file: dict[str, list[FindingItem]] = {}
    for f in findings:
        by_file.setdefault(f.file, []).append(f)
    by_file = _fold_alias_items(by_file, aliases_by_file, lambda f: (f.line, f.rule, f.message))
    with_findings = {path_key(fp, anchors) for fp in by_file}
    for norm in standalone_paths(ft):
        if norm not in with_findings:
            by_file[norm] = []
    return by_file


def _fold_alias_items[T](
    by_file: dict[str, list[T]],
    aliases_by_file: dict[str, list[str]] | None,
    identity: Callable[[T], tuple[object, ...]],
) -> dict[str, list[T]]:
    """Move each alias file's items under its canonical file, dropping an item the canonical already holds.

    `identity` names what makes two items the same (a finding by line, rule and message). Items
    an alias alone holds stay, so nothing a file reports is lost by folding it.
    """
    canonical_of = {alias: canonical for canonical, aliases in (aliases_by_file or {}).items() for alias in aliases}
    if not canonical_of.keys() & by_file.keys():
        return by_file
    folded: dict[str, list[T]] = {}
    seen: dict[str, set[tuple[object, ...]]] = {}
    # Canonical files first, so an alias item is the one dropped when both carry it.
    for path in sorted(by_file, key=lambda p: p in canonical_of):
        target = canonical_of.get(path, path)
        bucket, keys = folded.setdefault(target, []), seen.setdefault(target, set())
        for item in by_file[path]:
            key = identity(item)
            if target != path and key in keys:
                continue
            keys.add(key)
            bucket.append(item)
    return folded


def build_hints_by_file(
    hints: Iterable[Hint], anchors: PathAnchors, aliases_by_file: dict[str, list[str]] | None = None
) -> dict[str, list[Hint]]:
    """Build a file-keyed index of hints for inline display; an alias file's hints fold into its canonical's."""
    result: dict[str, list[Hint]] = {}
    if hints:
        for h in hints:
            norm = path_key(h.file, anchors)
            result.setdefault(norm, []).append(h)
    return _fold_alias_items(
        result,
        aliases_by_file,
        lambda h: (h.diagnostic_type, h.count, h.severity, h.error_count, h.warning_count),
    )


def build_regime_by_file(per_file_analysis: tuple[FileAnalysis, ...], anchors: PathAnchors) -> dict[str, Regime]:
    """Build a file-keyed index of per-file regimes from server analysis stats.

    Empty for offline runs (no `per_file_analysis`) — callers then render the
    neutral findings view.
    """

    regimes: dict[str, Regime] = {}
    for fa in per_file_analysis:
        regime = classify_regime(fa.stats)
        if regime is not None:
            regimes[path_key(fa.file, anchors)] = regime
    return regimes


def build_aliases_by_file(
    anchors: PathAnchors, findings: tuple[FindingItem, ...], discovered: dict[Path, list[Path]]
) -> dict[str, list[str]]:
    """Combine discovery-time symlink aliases with display-time same-dir content aliases.

    `discovered` maps each path to the alias paths already collapsed into it
    (symlinks to one inode). `compute_same_dir_content_aliases` runs against
    the union of files referenced by findings — catches manual AGENTS.md /
    CLAUDE.md pairs that classify under different agents but should render as
    one row. Returns a dict keyed by each file's path key, whose value lists the
    path keys of that file's aliases from both sources.
    """

    out: dict[str, list[str]] = {}
    for canonical, alias_paths in discovered.items():
        key = path_key(str(canonical), anchors)
        values = [path_key(str(a), anchors) for a in alias_paths]
        if values:
            out[key] = values

    finding_paths: set[Path] = set()
    for f in findings:
        p = Path(f.file)
        finding_paths.add(p if p.is_absolute() else (anchors.root / p))
    for canonical, alias_paths in compute_same_dir_content_aliases(finding_paths).items():
        key = path_key(str(canonical), anchors)
        values = [path_key(str(a), anchors) for a in alias_paths]
        if values:
            out.setdefault(key, []).extend(values)
    return out
