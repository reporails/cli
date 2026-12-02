"""A code_block atom's markdown is LITERAL, not rendered.

A fenced directive line the cascade recovers carries `format="code_block"` and its
raw text (`Never use **mock**`). The `**` is text typed inside a fence, not
rendered bold, so the rendered-appearance checks (bold-on-directive,
italic-constraints, unformatted-code) must NOT fire on it — while the
charge/count checks (has_constraint_atoms / has_directive_atoms, the fenced-
directive win) must still see it. These drive the REAL tokenizer end-to-end.
"""

from __future__ import annotations


from reporails_cli.core.mapper.parse import tokenize
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.ruleset import RulesetMap


def _rm(md: str, path: str = "rules.md") -> RulesetMap:
    atoms = tokenize(md, RunContext().home().cache_dir)
    for a in atoms:
        a.file_path = path
    return RulesetMap(
        schema_version="1.0.0",
        embedding_model="test",
        generated_at="2026-01-01T00:00:00Z",
        files=(),
        atoms=tuple(atoms),
    )
