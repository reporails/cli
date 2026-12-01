"""Shell-completion callbacks for `ails` arguments and options.

Each callback is wired to its consuming Argument / Option via the
`shell_complete=` parameter. The user runs `ails --install-completion`
once per shell to register them.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from pathlib import Path

from reporails_cli.core.discovery.agents import detect_agents
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.errors import ConfigUnreadableError
from reporails_cli.core.platform.rules.rules_query import list_known_agents, load_all_rules


def _no_candidates_when_config_unreadable(complete: Callable[[str], list[str]]) -> Callable[[str], list[str]]:
    """Wrap a completion callback so an unreadable config offers no candidates instead of an error."""

    @functools.wraps(complete)
    def guarded(incomplete: str) -> list[str]:
        try:
            return complete(incomplete)
        except ConfigUnreadableError:
            return []

    return guarded


def complete_rule_token(incomplete: str) -> list[str]:
    """Complete a rule ID (`CORE:S:0024`) or slug (`italic-constraints`)."""

    needle = incomplete.lower()
    out: set[str] = set()
    for rule in load_all_rules(RunContext()):
        if rule.id.lower().startswith(needle):
            out.add(rule.id)
        if rule.slug and rule.slug.startswith(needle):
            out.add(rule.slug)
    return sorted(out)


@_no_candidates_when_config_unreadable
def complete_capability(incomplete: str) -> list[str]:
    """Complete a capability keyword for the currently-detected agent."""
    from reporails_cli.core.classify.capability_paths import (  # pylint: disable=import-outside-toplevel  # startup: loads when completing
        available_capabilities,
    )

    project_root = Path.cwd()
    run = RunContext()
    detected = detect_agents(run, project_root)
    if not detected:
        return []
    agent_id = detected[0].agent_type.id
    caps = available_capabilities(run.rules().file_type_documents(agent_id), agent_id, run.project_config(project_root))
    return sorted(c for c in caps if c.startswith(incomplete))


def complete_agent(incomplete: str) -> list[str]:
    """Complete an agent name (`claude`, `codex`, `copilot`, ...)."""

    return sorted(a for a in list_known_agents(RunContext().rules_root()) if a.startswith(incomplete))


@_no_candidates_when_config_unreadable
def complete_target_token(incomplete: str) -> list[str]:
    """Complete a target token for `ails check`: bare capability, `capability:name`, or path prefix.

    Dispatch on shape: `<cap>:<prefix>` → name candidates for that capability;
    else → bare capability nouns (all-of-kind), `<cap>:` (one), and path candidates.
    """
    if ":" in incomplete:
        cap, name_prefix = incomplete.split(":", 1)
        return [f"{cap}:{n}" for n in _complete_capability_target_name(cap, name_prefix)]
    # Bare prefix: offer the bare noun (all-of-kind) and the `<cap>:` (one)
    # forms; paths fall through to the shell's default completion.
    caps = complete_capability(incomplete)
    return [*caps, *[f"{c}:" for c in caps]]


def _complete_capability_target_name(capability: str, name_prefix: str) -> list[str]:
    """Names declared under <capability> for the current agent (e.g. skills under .claude/skills/)."""
    from reporails_cli.core.classify.capability_paths import (  # pylint: disable=import-outside-toplevel  # startup: loads when completing
        list_capability_targets,
    )
    from reporails_cli.core.discovery.exclusions import (  # pylint: disable=import-outside-toplevel  # startup: loads when completing
        load_run_exclusions,
    )

    project_root = Path.cwd()
    run = RunContext()
    detected = detect_agents(run, project_root)
    if not detected:
        return []
    agent_id = detected[0].agent_type.id
    out: set[str] = set()
    exclusions = load_run_exclusions(run.project_config(project_root), project_root)
    for p in list_capability_targets(run, agent_id, capability, project_root, exclusions):
        # Take the directory or filename stem as the "name" the user types.
        stem = p.name if p.is_dir() else p.stem
        if stem.startswith(name_prefix):
            out.add(stem)
    return sorted(out)
