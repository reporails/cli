"""Decoration stripping runs before any atom exists, so no stage downstream sees it.

The splitter, the classifier, and the embedder all read atom text. When a
pictograph survives into that text it becomes a unit of its own or opens one, and
every downstream stage inherits the artefact. These cases pin the boundary of
what counts as decoration and what counts as content.
"""

from __future__ import annotations


from reporails_cli.core.mapper.parse import tokenize
from reporails_cli.core.platform.config.run_context import RunContext


def _headings(md: str) -> list:
    return [a for a in tokenize(md, RunContext().home().cache_dir, "structure-aware") if a.format == "heading"]
