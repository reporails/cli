"""The prompts the named-file tests share, each with exactly one finding, owned in one place for pytest and behave.

`TRIGGER_PROMPT` is a prompt whose one finding is `CONTENT_RULE`: a sentence holding two instructions. It carries
no link, no hedge and no instruction in its heading, so nothing else is reported on the file.
"""

from __future__ import annotations

CONTENT_RULE = "CORE:C:0058"
TRIGGER_PROMPT = "# Review notes\n\nRun `uv run pytest` and read the output before every commit.\n"

# A named prompt with exactly one trigger for the rules that query a file's mapped content: an instruction in its
# heading, reported as `CONTENT_QUERY_RULE`. No client check reports on it.
CONTENT_QUERY_RULE = "CORE:S:0039"
CONTENT_QUERY_PROMPT = "# Always run `pytest`\n\nRun `uv run pytest` before every commit.\n"
