"""Rule metadata for text display: docs links and labels."""

from __future__ import annotations

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.rules.rules_query import rule_slug, rule_title

_RULE_DOCS_BASE = "https://reporails.com/rules"


def rule_docs_url(run: RunContext, rule_id: str) -> str | None:
    """Public docs URL (`/rules/<agent|core>/<slug>`) for a canonical rule ID, or None."""
    parts = rule_id.split(":")
    if len(parts) != 3:
        return None
    slug = rule_slug(run, rule_id)
    if not slug:
        return None
    agent = "core" if parts[0] == "CORE" else parts[0].lower()
    return f"{_RULE_DOCS_BASE}/{agent}/{slug}"


def rule_label(run: RunContext, rule_id: str) -> dict[str, str] | None:
    """`{"title": ..., "url": ...}` for a canonical rule ID — a coding agent's label for a
    bare rule code. `url` is omitted when unresolvable; `None` when neither title nor url
    resolves (e.g. an unknown/retired rule ID)."""
    title = rule_title(run, rule_id)
    url = rule_docs_url(run, rule_id)
    if not title and not url:
        return None
    entry: dict[str, str] = {}
    if title:
        entry["title"] = title
    if url:
        entry["url"] = url
    return entry


def linked_rule_id(run: RunContext, rule: str) -> str:
    """Rule token as a Rich hyperlink to its docs page; plain canonical ID if unresolvable."""
    url = rule_docs_url(run, rule)
    return f"[link={url}]{rule}[/link]" if url else rule
