"""Verdict block of the text scorecard — the three lines a user reads first.

`Quality` (the state), `Fix now` (the next action), `Findings` (the size of the
rest), and the caption that reconciles a low score with a must-fix list. The
console here is the one the whole scorecard prints through.
"""

from __future__ import annotations

from collections import Counter

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FindingItem
from reporails_cli.core.platform.dto.models import SEVERITY_ORDER, Severity
from reporails_cli.core.platform.dto.platform import CombinedResult, Omissions
from reporails_cli.core.platform.rules.rules_query import rule_severity
from reporails_cli.formatters.text.display_constants import (
    conventions_phrase,
    counted,
    excluded_phrase,
    get_term_width,
)
from reporails_cli.formatters.text.funnel_cta import no_score_reason
from reporails_cli.formatters.text.rule_meta import rule_docs_url
from reporails_cli.formatters.text.score import score_color
from reporails_cli.formatters.triage import LeverageTier, resolve_leverage, split_conventions

console = Console()


def compute_score(result: CombinedResult, has_quality: bool) -> float | None:
    """Return the reported whole-project display score verbatim.

    The CLI renders it without re-deriving. Falls back to 0.0 when offline (no server quality).
    Returns `None` when the project has quality data but no scorable content (the
    reported `display_score` is itself `None` — no file had any charged atoms), so the
    caller renders "n/a (no scorable content)" rather than raising or fabricating 0.0.
    Also `None` when the run holds per-file rows and none of them carries a score: a reported
    project score then covers no scored file, so it is not shown.
    """
    if has_quality and result.quality is not None:
        if result.per_file_analysis and all(fa.display_score is None for fa in result.per_file_analysis):
            return None
        score = result.quality.display_score
        return float(score) if score is not None else None
    return 0.0


def _score_bar(score: float, bar_width: int, color: str) -> str:
    """Render a score bar with colored fill + dim gray empty.

    Splitting the markup at the fill boundary gives every bar a
    consistent gray baseline so the colored fill is the only visual
    variable that changes across rows.
    """
    filled = round(bar_width * score / 10)
    fill = "\u2593" * filled
    empty = "\u2591" * (bar_width - filled)
    return f"[{color}]{fill}[/{color}][dim]{empty}[/dim]"


# ── Scorecard sub-renderers ───────────────────────────────────────────


_VERDICT_LABEL_W = 10  # widest label is "Findings" plus two spaces


def _render_quality_line(result: CombinedResult, has_quality: bool, elapsed_s: str) -> float | None:
    """Print the Quality line and return the score it shows (`None` when it shows no score)."""
    bar_width = min(20, max(10, get_term_width() - 48))
    score: float | None = None
    has_quality_obj = has_quality and result.quality is not None
    if has_quality_obj:
        score = compute_score(result, has_quality)
    if score is not None:
        color = score_color(score)
        quality_bar = _score_bar(score, bar_width, color)
        value = f"[{color} bold]{score:>4.1f}[/{color} bold] / 10"
        console.print(f"  {'Quality':<{_VERDICT_LABEL_W - 1}}{value}  {quality_bar}{elapsed_s}")
    elif has_quality_obj:
        # Quality data exists but no file had any scorable content (display_score
        # is `None`, not a fabricated floor) — never raise, render the n/a line.
        console.print(f"  {'Quality':<{_VERDICT_LABEL_W}}[dim]n/a (no scorable content)[/dim]{elapsed_s}")
    else:
        reason = no_score_reason(result.reply.server_error)
        console.print(f"  {'Quality':<{_VERDICT_LABEL_W}}[dim]n/a ({reason})[/dim]{elapsed_s}")
    return score


def _render_verdict_block(
    run: RunContext,
    result: CombinedResult,
    has_quality: bool,
    elapsed_ms: float,
    *,
    hint_errors: int = 0,
    verbose: bool = False,
) -> None:
    """Render the three-line verdict: Quality, Fix now, Findings.

    Line one is the state — the single reported verdict, which already covers
    completeness and truncation, so a structurally incomplete or truncated
    file cannot read as high quality. Line two is the next action. Line three is the
    size of the rest. A caption beneath reconciles a low score with a must-fix list.
    """
    elapsed_s = f"  [dim]({elapsed_ms / 1000:.1f}s)[/dim]" if elapsed_ms else ""
    score = _render_quality_line(result, has_quality, elapsed_s)
    render_excluded_line(result.omissions, scored=score is not None)

    findings = list(result.findings or [])
    visible_errors = [f for f in findings if f.severity == "error"]

    _render_fix_now(run, visible_errors, hint_errors)
    listed, conventions = split_conventions(findings, verbose)
    _render_findings_line(result.stats.total_findings, verbose, len(listed), len(conventions))


def render_excluded_line(omissions: Omissions, *, scored: bool) -> None:
    """The folders and files the user left out of the run, under the Quality line; nothing when none were."""

    phrase = excluded_phrase(
        omissions.excluded_dirs,
        omissions.excluded_files,
        scored=scored,
        imported_counted=omissions.excluded_imported,
    )
    if phrase:
        # Two columns, so a long list wraps under its own value rather than back to the margin.
        grid = Table.grid()
        grid.add_column(width=2 + _VERDICT_LABEL_W, no_wrap=True)
        grid.add_column()
        grid.add_row(f"  {'Excluded':<{_VERDICT_LABEL_W}}", escape(phrase))
        console.print(grid)


# Lower ranks first: the strongest grade a reply put on a rule's errors, then the registry severity.
_GRADE_RANK = {LeverageTier.GATE_MOVER: 0, LeverageTier.CONDITIONAL: 1, LeverageTier.COSMETIC: 2}
_UNGRADED_RANK = len(_GRADE_RANK)


def _severity_rank(run: RunContext, rule_id: str) -> int:
    """The registry severity rank of a rule (most severe lowest); after every ranked severity when none is known."""
    severity = rule_severity(run, rule_id)
    return SEVERITY_ORDER[Severity(severity)] if severity else len(SEVERITY_ORDER)


def _top_error_rule(run: RunContext, errors: list[FindingItem]) -> tuple[str, int]:
    """The rule id with the most error findings and its count.

    Ties break on the strongest grade the reply put on the rule's errors (`gate_mover`, then
    `conditional`, then `cosmetic`, then ungraded), then on the rule's registry severity
    (`critical` down to `low`), then on rule id.
    """
    counts: Counter[str] = Counter()
    grade: dict[str, int] = {}
    for f in errors:
        rule = f.rule or ""
        counts[rule] += 1
        tier = resolve_leverage(f.impact_tier)
        grade[rule] = min(grade.get(rule, _UNGRADED_RANK), _GRADE_RANK[tier] if tier else _UNGRADED_RANK)
    rule = min(counts, key=lambda r: (-counts[r], grade[r], _severity_rank(run, r), r))
    return rule, counts[rule]


def _render_fix_now(run: RunContext, errors: list[FindingItem], hint_errors: int) -> None:
    """The next action: the error count and one entry point. Omitted when nothing is listed.

    On the free tier the errors held back as Pro diagnostics are named beside the visible
    count, so the number a user reads as "my errors" is not an under-count they discover
    after upgrading.
    """
    if not errors:
        return
    gated = f" [dim]({hint_errors:,} more in Pro)[/dim]" if hint_errors else ""
    rule, n = _top_error_rule(run, errors)
    url = rule_docs_url(run, rule)
    rule_cell = f"[link={url}]{rule}[/link]" if url else rule
    count = f" ({counted(n, 'error')})" if n > 1 else ""
    console.print(
        f"  {'Fix now':<{_VERDICT_LABEL_W}}[red]{counted(len(errors), 'error')}[/red]{gated}. "
        f"Start with {rule_cell}{count}."
    )


def _render_findings_line(total: int, verbose: bool, listed: int, conventions: int = 0) -> None:
    """The total of every finding; with conventions folded, how many are listed and how many are folded into one count.

    The `-v` hint is dropped once verbose, where every convention is listed and counted.
    """
    note = f" · {listed:,} listed · {conventions_phrase(conventions)}" if conventions else ""
    hint = (
        ""
        if verbose or not (total or conventions)
        else f" [dim]· -v to list {'them' if conventions else 'every one'}[/dim]"
    )
    console.print(f"  {'Findings':<{_VERDICT_LABEL_W}}{total:,} total{note}{hint}")
