"""Read-side queries over the framework rule registry.

Loads rules across agents, filters by capability + severity, sorts into
authoring-workflow order.
"""

from __future__ import annotations

from collections.abc import Mapping
from fnmatch import fnmatch
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.lexicon import CapabilityVocabulary
from reporails_cli.core.platform.dto.models import SEVERITY_ORDER, Category, Rule, Severity
from reporails_cli.core.platform.rules.registry import apply_agent_excludes, bundled_rules, load_rules_from_path

_CATEGORY_ORDER: dict[Category, int] = {
    Category.STRUCTURE: 0,
    Category.DIRECTION: 1,
    Category.COHERENCE: 2,
    Category.EFFICIENCY: 3,
    Category.MAINTENANCE: 4,
    Category.GOVERNANCE: 5,
}


def list_known_agents(root: Path) -> list[str]:
    """Agent IDs declared under `<root>/<agent>/`, excluding `core`."""
    if not root.exists():
        return []
    return sorted(p.name for p in root.iterdir() if p.is_dir() and p.name != "core" and not p.name.startswith("_"))


def load_all_rules(run: RunContext, agents: list[str] | None = None) -> list[Rule]:
    """Load CORE + every requested agent's rules; apply per-agent excludes."""
    root = run.rules_root()
    if not root.exists():
        return []
    agent_ids = agents if agents is not None else list_known_agents(root)
    by_id: dict[str, Rule] = {}
    by_id.update(load_rules_from_path(root, root / "core"))
    for agent in agent_ids:
        by_id.update(apply_agent_excludes(load_rules_from_path(root, root / agent), run.rules().config(agent).excludes))
    return sorted(by_id.values(), key=lambda r: r.id)


def capability_file_types(vocab: CapabilityVocabulary, capability: str | list[str]) -> set[str]:
    """The config file types a capability word names under `vocab`: a config key itself, a word a user may
    type for one (`skill`, `agent`), or a display alias folding several (`memories`)."""
    caps = [capability] if isinstance(capability, str) else list(capability)
    targets: set[str] = set()
    for cap in caps:
        key = vocab.input_forms.get(cap, cap)
        targets.update(vocab.fold.get(key, [key]))
    return targets


def filter_rules_by_capability(
    vocab: CapabilityVocabulary, rules: list[Rule], capability: str | list[str]
) -> list[Rule]:
    """Keep rules whose `match.type` includes any of the capabilities under `vocab` (or are universal)."""
    targets = capability_file_types(vocab, capability)
    out: list[Rule] = []
    for rule in rules:
        if rule.match is None or rule.match.type is None:
            out.append(rule)
            continue
        rule_types = rule.match.type if isinstance(rule.match.type, list) else [rule.match.type]
        if any(t in targets for t in rule_types):
            out.append(rule)
    return out


def filter_rules_by_severity(rules: list[Rule], min_severity: Severity) -> list[Rule]:
    """Keep rules at or above `min_severity` (critical > high > medium > low)."""
    threshold = SEVERITY_ORDER[min_severity]
    return [r for r in rules if SEVERITY_ORDER.get(r.severity, 99) <= threshold]


def sort_rules_for_authoring(rules: list[Rule]) -> list[Rule]:
    """Sort by category (workflow order), then severity, then id."""
    return sorted(
        rules,
        key=lambda r: (
            _CATEGORY_ORDER.get(r.category, 99),
            SEVERITY_ORDER.get(r.severity, 99),
            r.id,
        ),
    )


def rules_for_capability(run: RunContext, capability: str, agents: list[str] | None = None) -> list[Rule]:
    """Composite: load + filter by capability + sort."""
    vocab = run.capabilities().vocabulary()
    return sort_rules_for_authoring(filter_rules_by_capability(vocab, load_all_rules(run, agents=agents), capability))


@lru_cache(maxsize=4)
def _rule_index(rules_root: str, excludes: tuple[tuple[str, tuple[str, ...]], ...]) -> Mapping[str, Rule]:
    """Every bundled rule of a rules root by id: `core` plus each agent folder, minus the agent's `excludes` globs.

    Cached per rules root and per set of excludes, so an edit to either reads fresh."""
    by_id: dict[str, Rule] = {}
    if not Path(rules_root).exists():
        return MappingProxyType(by_id)
    by_id.update(bundled_rules(rules_root, "core"))
    for agent, patterns in excludes:
        by_id.update(
            {k: v for k, v in bundled_rules(rules_root, agent).items() if not any(fnmatch(k, pat) for pat in patterns)}
        )
    return MappingProxyType(by_id)


def find_rule_by_id(run: RunContext, rule_id: str) -> Rule | None:
    """Return the rule with `rule_id`, or None."""
    root = run.rules_root()
    excludes = tuple((agent, tuple(run.rules().config(agent).excludes)) for agent in list_known_agents(root))
    return _rule_index(str(root), excludes).get(rule_id)


def rule_title(run: RunContext, rule_id: str) -> str:
    """The title of a bundled rule, or an empty string when none is known."""
    rule = find_rule_by_id(run, rule_id)
    return (rule.title or "") if rule else ""


def rule_category(run: RunContext, rule_id: str) -> str:
    """The category (`structure` .. `governance`) of a bundled rule, or an empty string when none is known."""
    rule = find_rule_by_id(run, rule_id)
    return rule.category.value if rule else ""


def rule_severity(run: RunContext, rule_id: str) -> str:
    """The severity (`critical` .. `low`) of a bundled rule, or an empty string when none is known."""
    rule = find_rule_by_id(run, rule_id)
    return rule.severity.value if rule else ""


def rule_slug(run: RunContext, rule_id: str) -> str:
    """The slug of a bundled rule, or an empty string when none is known."""
    rule = find_rule_by_id(run, rule_id)
    return (rule.slug or "") if rule else ""
