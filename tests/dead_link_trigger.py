"""The named content-stage prompt plus one link to a missing file, for tests that assert the link finding.

Kept in its own link-named module: the prompt carries a deliberate dead link, which the test-quality floor
exempts only in a file whose path says it is about links.
"""

from __future__ import annotations

from tests.content_trigger import TRIGGER_PROMPT

DEAD_LINK_PROMPT = TRIGGER_PROMPT + "\nSee [the notes](notes.md).\n"
