"""Rule discovery for the rule-test harness.

Walks the framework rule tree (``core/<slug>/`` + ``<agent>/<slug>/``), loads
each rule's frontmatter + checks into a ``RuleInfo``, resolves agent config, and
classifies fixture files. This is the harness's lowest layer — the run, score,
and lint stages all build on the ``RuleInfo`` list it produces, so it depends on
the models but on no other harness module.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING

from reporails_cli.core.classify import classify_files, load_file_types
from reporails_cli.core.discovery.walk import list_dir
from reporails_cli.core.lint.harness_models import _FIXTURE_EXCLUDES
from reporails_cli.core.lint.regex.compiler import is_own_check
from reporails_cli.core.platform.contract.json_value import JsonObject, as_str
from reporails_cli.core.platform.dto.lint import RuleInfo, parent_rule_id
from reporails_cli.core.platform.dto.models import (
    Check,
    ClassifiedFile,
    FieldProblem,
    FileTypeDeclaration,
    Rule,
)
from reporails_cli.core.platform.rules.registry import RuleReadError, read_rule

if TYPE_CHECKING:
    from reporails_cli.core.platform.config.run_context import RunContext

logger = logging.getLogger(__name__)


def load_agent_config(
    run: RunContext,
    rules_root: Path,
    agent: str,
) -> tuple[list[FileTypeDeclaration], list[str]]:
    """Load agent config.yml and return (file_types, excludes).

    Args:
        run: The run whose agent config reader is used.
        rules_root: Rules repository root directory.
        agent: Agent name (e.g., "claude").

    Returns:
        Tuple of (file_type declarations, exclude_patterns).
    """
    config_path = run.rules().config_path(agent, rules_root)
    if not config_path.exists():
        logger.warning("Agent config not found: %s", config_path)
        return [], []
    return load_file_types(run, agent, [rules_root]), run.rules().config_at(config_path).excludes


def _classify_fixture(
    run: RunContext,
    fixture_root: Path,
    file_types: list[FileTypeDeclaration],
) -> list[ClassifiedFile]:
    """Classify files in a fixture directory against file type declarations."""
    return classify_files(fixture_root, _fixture_files(fixture_root), file_types, run)


def _fixture_files(root: Path) -> list[Path]:
    """Every file under `root` except the excluded names; a symlinked folder is not entered."""
    files: list[Path] = []
    for entry in list_dir(str(root)) or ():
        path = Path(entry.path)
        if entry.is_dir and not entry.is_symlink:
            files.extend(_fixture_files(path))
        elif path.is_file() and entry.name not in _FIXTURE_EXCLUDES:
            files.append(path)
    return files


def _sorted_subdirs(folder: Path) -> list[Path]:
    """The folders directly under `folder`, by name."""
    return [Path(e.path) for e in sorted(list_dir(str(folder)) or (), key=lambda e: e.name) if e.is_dir]


def _build_prefix_to_agent_map(run: RunContext, rules_root: Path) -> dict[str, str]:
    """Build NAMESPACE_PREFIX → agent_name map from agent configs.

    Reads the ``prefix`` field of each agent config.
    Returns mapping like ``{"CLAUDE": "claude", "CODEX": "codex"}``.
    """
    prefixes: dict[str, str] = {}
    for _, data in run.rules().configs_under(rules_root):
        prefix, agent = as_str(data.get("prefix")), as_str(data.get("agent"))
        if prefix and agent:
            prefixes[prefix] = agent
    return prefixes


# ── Rule discovery ──────────────────────────────────────────────────


def _relative(path: Path, root: Path) -> str:
    """`path` relative to `root` as posix text, `path` itself when it lies outside `root`."""
    return path.relative_to(root).as_posix() if path.is_relative_to(root) else str(path)


def _rule_matches_exclude(rule_id: str, patterns: list[str]) -> bool:
    """Check if a rule ID matches any exclude pattern (exact or NAMESPACE:*)."""
    for pattern in patterns:
        if pattern == rule_id:
            return True
        if pattern.endswith(":*") and rule_id.startswith(pattern[:-1]):
            return True
    return False


def _scan_root(run: RunContext, root: Path, agent: str | None = None) -> list[Path]:
    """Find rule directories under a single root.

    Layout: core/{slug}/ for core rules, {agent}/{slug}/ for each agent folder.
    """
    dirs: list[Path] = []

    core_dir = root / "core"
    if core_dir.exists():
        dirs.extend(_sorted_subdirs(core_dir))

    for folder, _ in run.rules().configs_under(root):
        if folder.name == "core" or (agent and folder.name != agent):
            continue
        dirs.extend(d for d in _sorted_subdirs(folder) if d.name != "tests")

    return dirs


def discover_rules(
    run: RunContext,
    rules_root: Path,
    *,
    filter_path: str | None = None,
    filter_rule: str | None = None,
    package_roots: list[Path] | None = None,
    excludes: list[str] | None = None,
    agent: str | None = None,
) -> list[RuleInfo]:
    """Discover rules by walking core/ and agents/*/rules/ directories.

    Args:
        run: The run whose agent config reader is used.
        rules_root: Primary rules repository root.
        filter_path: Optional path prefix filter.
        filter_rule: Optional rule coordinate filter (e.g., "CORE:S:0001").
        package_roots: Additional package roots to scan.
        excludes: Rule ID patterns to exclude.
        agent: Agent name filter for agent-specific rules.
    """
    excludes = excludes or []
    all_roots = [rules_root] + (package_roots or [])
    loaded = (
        _load_rule(root, slug_dir, filter_path, filter_rule, excludes)
        for root in all_roots
        for slug_dir in _scan_root(run, root, agent)
    )
    return [rule for rule in loaded if rule is not None]


def _load_rule(
    root: Path,
    slug_dir: Path,
    filter_path: str | None,
    filter_rule: str | None,
    excludes: list[str],
) -> RuleInfo | None:
    """The rule in `slug_dir`, or None when it has no `rule.md` frontmatter or a filter or exclude drops it.

    A rule whose checks cannot be read is returned with `load_error` set; one whose `rule.md` fields are
    rejected is returned with them in `field_problems`.
    """
    rule_md = slug_dir / "rule.md"
    if not rule_md.exists():
        return None
    rel_dir = slug_dir.relative_to(root).as_posix()
    if filter_path and not rel_dir.startswith(filter_path.rstrip("/")):
        return None

    rule: Rule | None = None
    meta: JsonObject = {}
    load_error = ""
    built_checks: list[Check] = []
    problems: tuple[FieldProblem, ...] = ()
    try:
        read = read_rule(rule_md)
    except RuleReadError as exc:
        meta = exc.frontmatter
        load_error = f"{_relative(exc.path, root)}: {exc.problem}" if exc.problem else ""
        built_checks, problems = exc.checks, exc.field_problems
    else:
        if read is None:
            return None
        rule, meta = read
    rule_id = rule.id if rule else as_str(meta.get("id"))
    if (filter_rule and rule_id != filter_rule) or _rule_matches_exclude(rule_id, excludes):
        return None

    return RuleInfo(
        rule_id=rule_id,
        slug=rule.slug if rule else as_str(meta.get("slug")),
        title=rule.title if rule else as_str(meta.get("title")),
        category=rule.category.value if rule else as_str(meta.get("category")),
        checks=list(rule.checks) if rule else built_checks,
        rule_dir=slug_dir,
        supersedes=(rule.supersedes if rule else as_str(meta.get("supersedes"))) or "",
        inherited=(rule.inherited if rule else as_str(meta.get("inherited"))) or "",
        frontmatter_read=bool(meta),
        severity_declared=bool(meta.get("severity")),
        enforcement_required=bool(meta.get("enforcement_required")),
        enforcement_mechanism_named=bool(meta.get("enforcement_mechanism")),
        load_error=load_error,
        field_problems=problems,
        rule_md_label=_relative(rule_md, root),
    )


def discover_agent_rules(
    run: RunContext,
    rules_root: Path,
    agent: str,
    *,
    package_roots: list[Path] | None = None,
) -> list[RuleInfo]:
    """Discover the rules of one agent: its own rules plus core, minus what its config excludes."""
    _, excludes = load_agent_config(run, rules_root, agent)
    return discover_rules(
        run,
        rules_root,
        package_roots=package_roots,
        excludes=excludes,
        agent=agent,
    )


def apply_check_inheritance(rules: list[RuleInfo]) -> None:
    """Merge a parent's checks into every rule that `supersedes:` or `inherited:` it.

    The parent's checks go in front of the child's own, except a parent check that one of the child's
    checks `replaces:`. Each affected `RuleInfo.checks` is changed in place. A rule whose parent is not
    in `rules`, or did not load, keeps its own checks only.
    """
    by_id = {r.rule_id: r for r in rules if not r.load_failure}
    for rule in rules:
        parent = by_id.get(parent_rule_id(rule))
        if parent is None:
            continue
        replaced_ids = {c.replaces for c in rule.checks if c.replaces}
        inherited_checks = [c for c in parent.checks if c.id not in replaced_ids]
        rule.checks = inherited_checks + list(rule.checks)


def ancestor_ids(rules: list[RuleInfo]) -> dict[str, frozenset[str]]:
    """For each rule, the ids of the rules above it in its `supersedes:` / `inherited:` chain, at any depth."""
    by_id = {r.rule_id: r for r in rules if not r.load_failure}
    chains: dict[str, frozenset[str]] = {}
    for rule in rules:
        chain: list[str] = []
        parent_id = parent_rule_id(rule)
        while parent_id and parent_id not in chain and parent_id != rule.rule_id:
            chain.append(parent_id)
            parent = by_id.get(parent_id)
            parent_id = parent_rule_id(parent) if parent else ""
        chains[rule.rule_id] = frozenset(chain)
    return chains


def misnamed_checks(rule: RuleInfo, ancestors: frozenset[str]) -> list[Check]:
    """The checks of `rule` whose id names neither the rule nor a rule above it in its chain (`ancestors`).

    A check that names no rule the check belongs to does not run under it, so such a check is an
    authoring error: its id has to start with the rule id.
    """
    return [
        check
        for check in rule.checks
        if check.id
        and not is_own_check(rule.rule_id, check.id)
        and not any(is_own_check(above, check.id) for above in ancestors)
    ]


def misnamed_message(rule: RuleInfo, check: Check) -> str:
    """The refusal of a check whose id the rule does not own: the file, the check id and the prefix it needs."""
    prefix = rule.rule_id.replace(":", ".") + "."
    file = "checks.yml" if (rule.rule_dir / "checks.yml").exists() else "rule.md"
    where = Path(rule.rule_md_label).with_name(file).as_posix() if rule.rule_md_label else str(rule.rule_dir / file)
    return f"{where}: check '{check.id}' must start with '{prefix}'; `ails check` does not run it under {rule.rule_id}"
