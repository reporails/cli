"""The mapper's registry-pattern match and the path-tag classifier use the shared glob matcher.

`*` stays inside one path segment (as in the classify match), a directory pattern names the
`.md` files at any depth under it, and a machine-config surface matches by its trailing segments.
"""

from __future__ import annotations


from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.utils.utils import config_pattern_matches


def _matches(rel: str, pattern: str, *, full_path: str | None = None, ignore_case: bool = False) -> bool:
    """`config_pattern_matches` over the home and `~` expansion a fresh run context reads."""
    run = RunContext()
    return config_pattern_matches(
        rel,
        pattern,
        full_path=full_path,
        home=run.home().user_home,
        expand_user=run.expand_user,
        ignore_case=ignore_case,
    )
