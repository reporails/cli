"""Negation on a line: a descriptive "No X is Y" reads neutral and a prohibition chain raises no
`must_constraint` map-validation warning."""

from __future__ import annotations


from reporails_cli.core.mapper.parse import tokenize
from reporails_cli.core.platform.config.run_context import RunContext


def _charged(text: str) -> list:
    return [a for a in tokenize(text, RunContext().home().cache_dir) if a.kind != "heading"]
