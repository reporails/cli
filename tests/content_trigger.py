"""The one deliberate content-stage trigger the named-file tests share, owned in one place for pytest and behave.

A named prompt with exactly one trigger: a sentence holding two instructions, which only the content stage (the
rules that read the mapped sentences of a file) reports as `CONTENT_RULE`. It carries no link, no hedge and no
instruction in its heading, so no other producer reports on the file.
"""

from __future__ import annotations

CONTENT_RULE = "CORE:C:0058"
TRIGGER_PROMPT = "# Review notes\n\nRun `uv run pytest` and read the output before every commit.\n"
# The same prompt with a link to a file that does not exist: the link finding is what a run that checks links reports.
DEAD_LINK_PROMPT = TRIGGER_PROMPT + "\nSee [the notes](notes.md).\n"
