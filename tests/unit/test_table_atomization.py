"""How a markdown table is broken into units and scored.

A table creates no units of its own. A row is one LINE, the pipe is a mid-line
delimiter, and the ordinary line rules decide the rest: sentence edges cut, cell
edges do not, and every row — header included — is read rather than skipped.
"""

from __future__ import annotations


from reporails_cli.core.mapper.parse import tokenize
from reporails_cli.core.platform.config.run_context import RunContext


def _rows(md: str) -> list:
    return [a for a in tokenize(md, RunContext().home().cache_dir, "structure-aware") if a.format == "table"]


_TABLE = """| Rule | Requirement |
|---|---|
| `ails check` | Always run it before commit. Do not skip it. |
| Emoji ban | Never use **emoji** in a heading |
"""
