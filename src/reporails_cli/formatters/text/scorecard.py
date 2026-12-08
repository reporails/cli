"""Scorecard rendering for text-mode CLI output.

Renders the bottom summary section: score bar, scope, findings, compliance, CTA.
"""

from __future__ import annotations

import fnmatch
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from rich.text import Text

from reporails_cli.core.classify.generic_type import GENERIC_TYPE_NAME
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.classify import STANDALONE_TYPE_NAME
from reporails_cli.core.platform.dto.diagnostics import FileAnalysis, FindingItem, FindingSeverity, FunnelError, Hint
from reporails_cli.core.platform.dto.discovery import AgentSurfaceTables
from reporails_cli.core.platform.dto.models import CATEGORY_CODES, Level
from reporails_cli.core.platform.dto.platform import CombinedResult
from reporails_cli.core.platform.dto.ruleset import RulesetMap
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.core.platform.policy.levels import LEVEL_LABELS
from reporails_cli.core.platform.rules.rules_query import rule_title
from reporails_cli.core.platform.runtime.merger import overlapping_pairs
from reporails_cli.core.platform.utils.utils import path_key
from reporails_cli.formatters.text.display_constants import (
    GROUP_LABELS,
    HEALTH_BAR_WIDTH,
    HRULE,
    NAMED_OVERLAP_PAIRS,
    RECLASSIFIABLE_PATH_TAGS,
    SURFACE_BAR_ORDER,
    Element,
    counted,
    element_namer,
    get_term_width,
    group_element_pairs,
    more_pairs_line,
    partner_list,
    path_tag,
    standalone_paths,
)
from reporails_cli.formatters.text.funnel_cta import PRO_HEAL_FOOTER_LINE, UNPAID_PITCH_LINE, upgrade_link_line
from reporails_cli.formatters.text.health import SurfaceHealth, count_tag, mean_display_score
from reporails_cli.formatters.text.item_scorecard import render_item_health
from reporails_cli.formatters.text.rule_meta import rule_docs_url
from reporails_cli.formatters.text.score import score_color
from reporails_cli.formatters.text.verdict import (
    _render_verdict_block,
    _score_bar,
    compute_score,
    console,
)
from reporails_cli.formatters.triage import split_conventions, tally_rules

__all__ = ["ScopeInfo", "ScorecardDetail", "compute_score", "compute_surface_scores", "print_scorecard"]


# ── Score computation ─────────────────────────────────────────────────


def _hint_totals(hints: tuple[Hint, ...]) -> tuple[int, int]:
    """Sum the error and warning counts of `hints`."""
    if not hints:
        return 0, 0
    errors = sum(h.error_count for h in hints)
    warnings = sum(h.warning_count for h in hints)
    return errors, warnings


# ── Surface health ────────────────────────────────────────────────────

# `imported` (eager `@`-imports) earns a scored bar. `referenced` (discoverable markdown
# links) deliberately gets NO surface bar — the harness never loads it, so a score would be
# a false signal; its findings surface in the Referenced file-panel group instead.


def _surface_key(
    tables: AgentSurfaceTables, rel: str, ft_by_path: dict[str, str], skill_of: dict[str, str] | None
) -> str:
    """Surface tag for a path.

    A file inside a skill folder is on the Skills surface first, whatever else marks it. With a
    skill lookup (a ruleset map is present) membership alone decides Skills, so a `SKILL.md`
    outside every skill folder is a plain file; without one the path-based tag decides.
    `@`-import-reached files (`file_type == "generic"`, eager) map to the Imported surface and a named
    file no agent loads (`standalone`) to a surface of its own; every
    other path takes the `path_tag` tag, corrected for two shapes a path-only, Claude-shaped
    classifier cannot see on its own: an agent whose main file sits one fixed directory deep
    (Copilot) reads as `nested`, and a path-scoped rule surface named or extended differently
    from Claude's own (`.github/instructions/*.instructions.md`, Cursor's `.mdc`) matches nothing
    at all and falls back to the generic `file` tag. Both are re-keyed here from every agent's
    own bundled config.
    """
    if skill_of is not None and rel in skill_of:
        return "skills"
    file_type = ft_by_path.get(rel, "")
    if file_type == GENERIC_TYPE_NAME:
        return "imported"
    if file_type == STANDALONE_TYPE_NAME:
        return file_type
    tag = path_tag(tables, rel, skill_of).split(":")[0]
    if tag in RECLASSIFIABLE_PATH_TAGS and rel.lstrip("/") in tables.main_literal_paths:
        return "main"
    if tag == "file":
        parts = Path(rel).parts
        name = Path(rel).name
        if tables.rule_dir_names & set(parts) and any(fnmatch.fnmatchcase(name, g) for g in tables.rule_filename_globs):
            return "rules"
    return tag


def _surface_paths(
    tables: AgentSurfaceTables,
    ruleset_map: RulesetMap | None,
    anchors: PathAnchors,
    *,
    ft_by_path: dict[str, str],
    skill_of: dict[str, str] | None,
) -> dict[str, set[str]]:
    """Files per surface from the ruleset map's authoritative file list."""
    surface_paths: dict[str, set[str]] = {}
    if ruleset_map is not None:
        try:
            for fr in ruleset_map.files:
                rel = path_key(fr.path, anchors)
                surface_paths.setdefault(_surface_key(tables, rel, ft_by_path, skill_of), set()).add(rel)
        except (AttributeError, TypeError):
            pass
    # A named file no agent loads is in the run whether or not the map holds it.
    if named := standalone_paths(ft_by_path):
        surface_paths.setdefault(STANDALONE_TYPE_NAME, set()).update(named)
    return surface_paths


def _group_by_surface[T: (FindingItem, FileAnalysis)](
    tables: AgentSurfaceTables,
    items: Iterable[T],
    anchors: PathAnchors,
    *,
    ft_by_path: dict[str, str],
    skill_of: dict[str, str] | None,
) -> dict[str, list[T]]:
    """Group findings or per-file analyses by surface, re-normalizing defensively.

    Server per-file paths are absolute, but `main` keys on root-level path depth, so each path is
    normalized to the project-relative form first or every absolute path falls out of `main`.
    """
    grouped: dict[str, list[T]] = {}
    for it in items:
        key = _surface_key(tables, path_key(it.file, anchors), ft_by_path, skill_of)
        grouped.setdefault(key, []).append(it)
    return grouped


def _surface_health(
    key: str,
    findings: list[FindingItem],
    analyses: list[FileAnalysis],
    *,
    known_paths: set[str] | None,
    anchors: PathAnchors,
    skill_of: dict[str, str] | None,
    verbose: bool,
) -> SurfaceHealth:
    """Health record of one surface from its findings, analyses and discovered files.

    The counts are of the findings the surface's section lists (conventions folded out unless `verbose`)."""
    listed = split_conventions(findings, verbose)[0]
    by_severity = Counter(f.severity for f in listed)
    # Files: prefer mapper discovery, fall back to the files findings/analysis name.
    paths = (known_paths or set()) | {
        path_key(p, anchors) for p in [*(f.file for f in findings), *(a.file for a in analyses)]
    }
    return SurfaceHealth(
        name=GROUP_LABELS.get(key, key.title()),
        # Mean of the reported per-file display scores over the surface's files.
        score=mean_display_score(analyses),
        file_count=len(paths),
        item_count=len({(skill_of or {}).get(p, p) for p in paths}),
        finding_count=len(listed),
        errors=by_severity["error"],
        category_breakdown=_count_categories(listed),
    )


def compute_surface_scores(
    tables: AgentSurfaceTables,
    result: CombinedResult,
    anchors: PathAnchors,
    *,
    ruleset_map: RulesetMap | None = None,
    file_type_by_path: dict[str, str] | None = None,
    skill_of: dict[str, str] | None,
    verbose: bool = True,
) -> list[SurfaceHealth]:
    """Compute per-surface health scores from combined result.

    A surface's finding count is the findings its section lists: outside `verbose` the documentation
    conventions are folded out of it, as they are out of the section's own count.

    When ruleset_map is provided, file counts come from the mapper's
    discovery (all scanned files), not just files with findings.

    The project root of `anchors` is used to relativize `ruleset_map.files` paths before
    classification — `classify_file` distinguishes `main` (root-level) from
    `nested` (subdirectory copies) by path-component count, which only works
    on relative paths. `result.findings` and `result.per_file_analysis`
    already carry relative paths; `ruleset_map.files` does not.
    """

    # Per-path classifier file_type (computed at the composition root for generic-scanned
    # files) routes `@`-import-reached files to the Imported surface.
    ft_by_path = file_type_by_path or {}

    surface_paths = _surface_paths(tables, ruleset_map, anchors, ft_by_path=ft_by_path, skill_of=skill_of)
    surface_findings = _group_by_surface(tables, result.findings, anchors, ft_by_path=ft_by_path, skill_of=skill_of)
    surface_analysis = _group_by_surface(
        tables, result.per_file_analysis, anchors, ft_by_path=ft_by_path, skill_of=skill_of
    )

    # Collect all surfaces from any source
    all_keys = set(surface_findings) | set(surface_analysis) | set(surface_paths)
    return [
        _surface_health(
            key,
            surface_findings.get(key, []),
            surface_analysis.get(key, []),
            verbose=verbose,
            known_paths=surface_paths.get(key),
            anchors=anchors,
            skill_of=skill_of,
        )
        for key in SURFACE_BAR_ORDER
        if key in all_keys
    ]


def _count_categories(findings: list[FindingItem]) -> dict[str, int]:
    """Group findings by rule-id-derived Category value.

    Takes the second segment of each finding's rule id and maps it via `CATEGORY_CODES`.
    A rule name without a known category code is skipped, so the breakdown stays
    consistent with the per-finding categories.
    """

    counts: Counter[str] = Counter()
    for f in findings:
        parts = (f.rule or "").split(":")
        if len(parts) < 2:
            continue
        category = CATEGORY_CODES.get(parts[1])
        if category is None:
            continue
        counts[category.value] += 1
    return dict(counts)


def _surface_cell(s: SurfaceHealth, label_width: int = 13, count_width: int = 0) -> str:
    """Format one surface as a Rich-markup cell: 'Name (N):  ▓▓▓▓▓▓▓▓▓▓▓░░░░  7.2  27 findings · 10 errors'.

    label_width pads the name column to the widest label in the set so the two
    columns stay aligned when a long name carries a 2-digit count; count_width
    right-aligns the finding counts the same way.
    """
    label = f"{s.name} ({s.item_count}):"
    tag = count_tag(s, count_width)
    if s.score is None:
        empty = "░" * HEALTH_BAR_WIDTH
        return f"{label:<{label_width}s} [dim]{empty}[/dim]  [dim]not scored[/dim]{tag}"
    color = score_color(s.score)
    health_bar = _score_bar(s.score, HEALTH_BAR_WIDTH, color)
    return f"{label:<{label_width}s} {health_bar}  [{color} bold]{s.score:>4.1f}[/{color} bold]{tag}"


def _render_surface_health(surfaces: list[SurfaceHealth]) -> None:
    """Render compact 2-column per-surface health bars.

    Single-surface case is suppressed: the top `Score:` already
    represents that surface, so a second bar would just restate the
    same number.
    """
    if len(surfaces) <= 1:
        return
    label_width = max(len(f"{s.name} ({s.item_count}):") for s in surfaces)
    count_width = max(len(f"{s.finding_count:,}") for s in surfaces)
    cells = [_surface_cell(s, label_width=label_width, count_width=count_width) for s in surfaces]
    # Pair two cells per row only when the widest pair fits the terminal; a pair
    # that overflows wraps its second label onto the next line and the grid
    # stops reading as rows.
    widest = max(Text.from_markup(c).cell_len for c in cells)
    per_row = 2 if 2 + widest + 4 + widest <= get_term_width() else 1
    console.print()
    for i in range(0, len(cells), per_row):
        row = cells[i : i + per_row]
        console.print("  " + "    ".join(row))


@dataclass
class ScopeInfo:
    """Instruction scope breakdown for scorecard rendering."""

    type_str: str = ""
    n_dir: int = 0
    n_con: int = 0
    n_amb: int = 0
    n_prose: int = 0
    n_atoms: int = 0


def _render_scope(scope: ScopeInfo, has_surface_health: bool = False) -> None:
    """Render the Scope section of the scorecard."""
    console.print()
    console.print("  Scope:")
    # capabilities line is replaced by surface health bars when available
    if scope.type_str and not has_surface_health:
        console.print(f"    capabilities: {scope.type_str}")
    instr_parts = []
    if scope.n_dir or scope.n_prose:
        pct = round(100 * scope.n_prose / scope.n_atoms) if scope.n_atoms else 0
        instr_parts.append(f"{scope.n_dir} directive / {scope.n_prose} prose ({pct}%)")
    if scope.n_con or scope.n_amb:
        con_parts = [f"{scope.n_con} constraint"]
        if scope.n_amb:
            con_parts.append(f"{scope.n_amb} ambiguous")
        instr_parts.append(" / ".join(con_parts))
    if instr_parts:
        console.print(f"    instructions: {instr_parts[0]}")
        for extra in instr_parts[1:]:
            console.print(f"                  {extra}")


def _render_overlap_groups(groups: list[tuple[str, list[str]]], n_pairs: int) -> None:
    """Name the first overlapping element pairs and count the rest."""
    noun = "pair overlaps" if n_pairs == 1 else "pairs overlap"
    console.print(f"  {n_pairs} element {noun} in topic \u2014 keep each topic in one file")
    width = max((len(head) for head, _ in groups[:NAMED_OVERLAP_PAIRS]), default=0)
    for head, partners in groups[:NAMED_OVERLAP_PAIRS]:
        console.print(f"    [dim]{head:<{width}} \u2194 {partner_list(partners)}[/dim]")
    if hidden := sum(len(partners) for _head, partners in groups[NAMED_OVERLAP_PAIRS:]):
        console.print(f"    [dim]{more_pairs_line(hidden)}[/dim]")


def _render_cross_file_counts(
    result: CombinedResult, anchors: PathAnchors, element_of: Callable[[str], Element] | None = None
) -> None:
    """Render the cross-file repetition and topic-overlap counts.
    With detailed rows the headline counts the element pairs named below; else the `stats` count stands.
    """

    n_reps = result.stats.cross_file_repetitions
    if n_reps:
        console.print(f"  {n_reps} cross-file repetition{'s' if n_reps != 1 else ''}")
    n_pairs = result.stats.cross_file_overlaps
    if not n_pairs:
        return
    groups: list[tuple[str, list[str]]] = []
    if pairs := overlapping_pairs(result.cross_file):
        element_of = element_of or element_namer(None, anchors, None)
        groups = group_element_pairs([(element_of(file_1), element_of(file_2)) for file_1, file_2 in pairs])
        n_pairs = sum(len(partners) for _head, partners in groups)
        if not n_pairs:
            return
    _render_overlap_groups(groups, n_pairs)


_TOP_RULES_SHOWN = 4
_RULE_SEVERITY_LABEL = {"error": "[red]err [/red]", "warning": "[yellow]warn[/yellow]", "info": "info"}


def _top_rule_rows(findings: Iterable[FindingItem]) -> list[tuple[str, int, FindingSeverity, str]]:
    """Return up to four rules ranked by finding count.

    Each entry: (rule_id, count, severity, sample_message). Severity is the
    worst severity (error > warning > info) recorded for that rule across
    the findings list; sample_message is the first finding's message,
    truncated for the scorecard column.
    """
    rows = [(t.rule, t.count, t.severity, t.message) for t in tally_rules(findings)]
    return rows[:_TOP_RULES_SHOWN]


_QUOTE_CHARS = "'\"`"


def _open_quote_start(text: str) -> int | None:
    """Index of the quote or backtick that `text` leaves open, or None when it closes every one.

    An apostrophe inside a word (`don't`) is not a quote."""
    opener: str | None = None
    start = 0
    for i, ch in enumerate(text):
        if ch not in _QUOTE_CHARS:
            continue
        if opener is None:
            if ch == "'" and i > 0 and text[i - 1].isalnum():
                continue
            opener, start = ch, i
        elif ch == opener:
            opener = None
    return start if opener is not None else None


def _first_sentence(message: str) -> str:
    """The message up to its first sentence end, never ending inside a quoted or backticked token."""
    for i, ch in enumerate(message):
        ends_sentence = ch == "—" or (ch == "." and (i + 1 == len(message) or message[i + 1].isspace()))
        if ends_sentence and _open_quote_start(message[:i]) is None:
            return message[:i].strip()
    return message.strip()


def _fit(text: str, width: int) -> str:
    """`text` cut to `width` columns with an ellipsis, backing off a token the cut would split."""
    if len(text) <= width:
        return text
    cut = text[: width - 1]
    opened = _open_quote_start(cut)
    if opened is not None and opened > 0:
        cut = cut[:opened]
    return cut.rstrip() + "…"


def _rule_label(run: RunContext, rule: str, message: str) -> str:
    """What a Top-rules row says about a rule: its title, else the message's first sentence."""
    return rule_title(run, rule) or _first_sentence(message)


def _top_rule_row(
    run: RunContext, rule: str, count: int, *, severity: str, message: str, widths: tuple[int, int, int]
) -> str:
    """One Top-rules row; `widths` is (rule column, count column, snippet) in characters."""
    rule_w, count_w, snippet_w = widths
    label = _RULE_SEVERITY_LABEL.get(severity, severity)
    snippet = _fit(_rule_label(run, rule, message), snippet_w)
    # Hyperlink the ID but pad by its visible length — the link markup is zero-width.
    url = rule_docs_url(run, rule)
    rule_cell = f"[link={url}]{rule}[/link]" if url else rule
    pad = " " * max(0, rule_w - len(rule))
    return f"    {rule_cell}{pad} x{count:<{count_w}} {label}  {snippet}"


def _render_top_rules(run: RunContext, all_findings: tuple[FindingItem, ...], verbose: bool = True) -> None:
    """Render the Top-rules block in the whole-repo scorecard.

    Outside verbose output the documentation conventions are left out, as they are in the file cards.
    """
    findings, _ = split_conventions(all_findings, verbose)
    if not findings:
        return
    rows = _top_rule_rows(findings)
    if not rows:
        return
    tw = get_term_width()
    console.print()
    console.print("  Top rules (by finding count):")
    rule_w = max((len(r[0]) for r in rows), default=12)
    max_count = max(r[1] for r in rows)
    count_w = len(str(max_count)) + 1  # for the x prefix
    # 4 (indent) + rule_w + 1 + count_w + 1 + 6 (severity label cell) + 2 (gap)
    fixed = 4 + rule_w + 1 + count_w + 1 + 6 + 2
    snippet_w = max(20, tw - fixed - 2)
    for rule, count, severity, message in rows:
        console.print(
            _top_rule_row(run, rule, count, severity=severity, message=message, widths=(rule_w, count_w, snippet_w))
        )


def _render_results_summary(
    result: CombinedResult,
    anchors: PathAnchors,
    element_of: Callable[[str], Element] | None = None,
) -> None:
    """Render pro diagnostics + cross-file counts.

    The error/warning/info breakdown now lives in the top verdict block's Findings
    line, so it is not repeated here.
    """
    pro_total = sum(h.count for h in result.hints) if result.hints else 0
    hint_errors, hint_warnings = _hint_totals(result.hints)
    if pro_total:
        console.print()
        pro_parts = []
        if hint_errors:
            pro_parts.append(f"[red]{counted(hint_errors, 'error')}[/red]")
        if hint_warnings:
            pro_parts.append(counted(hint_warnings, "warning"))
        pro_detail = f" ({' \u00b7 '.join(pro_parts)})" if pro_parts else ""
        console.print(f"  [dim]+ {counted(pro_total, 'Pro diagnostic')}{pro_detail}[/dim]")

    _render_cross_file_counts(result, anchors, element_of)


# ── Scorecard ─────────────────────────────────────────────────────────


@dataclass
class ScorecardDetail:
    """What the summary lists beneath the verdict: health bars and the path context for findings."""

    anchors: PathAnchors
    surface_health: list[SurfaceHealth] | None = None
    item_health: list[SurfaceHealth] | None = None
    element_of: Callable[[str], Element] | None = None


def _render_agent_and_level(level: Level, agent: str) -> None:
    """Render the Agent and Level lines."""
    if agent:
        console.print(f"  Agent: {agent.title()}")
    else:
        console.print("  Agent: not determined, only the rules every agent shares ran")
        console.print("  [dim]Name your agent: --agent <name>, or ails config set default_agent <name>[/dim]")

    label = LEVEL_LABELS.get(level, "Unknown")
    console.print(f"  Level: {level.value} [bold]{label}[/bold]")


def _render_health_bars(has_quality: bool, scope: ScopeInfo | None, detail: ScorecardDetail) -> None:
    """Render the scope block and exactly one of the surface bars or the per-item bars."""
    surface_health, item_health = detail.surface_health, detail.item_health
    # Offline runs carry no server scores, so suppress the per-surface / per-item bars
    # entirely — rendering every surface as "not scored" reads as broken. The "Quality
    # n/a (server diagnostics unavailable)" headline already states the offline state.
    multi_surface = has_quality and surface_health is not None and len(surface_health) > 1
    has_items = has_quality and item_health is not None and len(item_health) > 1
    if scope is not None:
        _render_scope(scope, has_surface_health=multi_surface or has_items)

    if multi_surface and surface_health is not None:
        _render_surface_health(surface_health)
        # Generic-scanned `@`-imports now count toward Quality — name the headline shift
        # so the number isn't a surprise the user has to reverse-engineer.
        if any(s.name == "Imported" for s in surface_health):
            console.print("\n  [dim]Imported files (@-imports) are eagerly loaded, so they count toward Quality.[/dim]")
    elif has_items and item_health is not None:
        render_item_health(item_health)


def _render_tier_footer(has_api_key: bool, server_error: FunnelError | None, tier: str, total_findings: int) -> None:
    """One line per run that has findings, in place of any per-finding remedy; a run with none prints nothing.

    The reply carries none for an anonymous or free run. The line is keyed on whether a
    key is held, not on the reported tier: a signed-in free user told to run
    `ails login` is sent to a dead end. Never claims a fix for every
    finding — only that Pro adds the remedies and the order to apply them.
    """
    refused = server_error is not None

    if not total_findings:
        return
    if tier == "free" and not refused:
        console.print()
        console.print(UNPAID_PITCH_LINE)
        if has_api_key:
            console.print(upgrade_link_line())
        else:
            console.print("  \u2192 sign in with [bold]ails login[/bold], then upgrade to Pro")
    elif tier == "Pro" and not refused:
        console.print()
        console.print(PRO_HEAL_FOOTER_LINE)


def print_scorecard(
    run: RunContext,
    result: CombinedResult,
    *,
    tier: str = "",
    elapsed_ms: float = 0,
    agent: str = "",
    scope: ScopeInfo | None = None,
    verbose: bool = False,
    detail: ScorecardDetail,
) -> None:
    """Print the bottom scorecard — the payoff users scroll to.

    Exactly one of {surface_health (multi-surface), item_health
    (capability listing)} renders below the scope block. Single-surface
    single-file runs render neither — the top `Score:` covers it.
    """
    hint_errors, _ = _hint_totals(result.hints)

    console.print(f"  [dim]\u2500\u2500 Summary {HRULE}[/dim]\n")

    has_quality = result.quality is not None
    _render_verdict_block(run, result, has_quality, elapsed_ms, hint_errors=hint_errors, verbose=verbose)
    _render_agent_and_level(result.level, agent)
    _render_health_bars(has_quality, scope, detail)

    _render_top_rules(run, result.findings, verbose)

    _render_results_summary(result, detail.anchors, detail.element_of)

    _render_tier_footer(run.has_api_key(), result.reply.server_error, tier, result.stats.total_findings)

    console.print()
