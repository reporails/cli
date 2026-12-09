"""Rule runner — iterate YAML rule definitions and dispatch checks.

Replaces the old engine.py pipeline with a simplified runner that
dispatches mechanical and deterministic checks, producing LocalFinding
instances directly.

Content-quality checks (type=content_query) run separately via
run_content_quality_checks() against the RulesetMap.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Callable, Mapping
from pathlib import Path

from reporails_cli.core.classify import classify_files, load_file_types
from reporails_cli.core.lint.content_checker import run_content_checks
from reporails_cli.core.lint.mechanical.runner import run_mechanical_checks
from reporails_cli.core.lint.regex import run_checks
from reporails_cli.core.lint.regex.compiler import checks_run, display_severity
from reporails_cli.core.mapper.skills import skill_entry_paths, skill_membership
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import SEVERITY_RANK
from reporails_cli.core.platform.dto.discovery import RunExclusions
from reporails_cli.core.platform.dto.lint import parent_rule_id
from reporails_cli.core.platform.dto.models import ClassifiedFile, Execution, LocalFinding, Rule, RuleType
from reporails_cli.core.platform.dto.ports import GitIgnored
from reporails_cli.core.platform.dto.results import ConfiguredRoot, ProjectConfig
from reporails_cli.core.platform.dto.ruleset import RulesetMap
from reporails_cli.core.platform.policy.matching import deterministic_targets
from reporails_cli.core.platform.rules.registry import load_rules

logger = logging.getLogger(__name__)


def _collect_mechanical_findings(
    run: RunContext,
    rules: dict[str, Rule],
    project_dir: Path,
    classified: list[ClassifiedFile],
    *,
    scoped: bool = False,
    project_checks: str = "all",
    exclusions: RunExclusions,
) -> list[LocalFinding]:
    """Run mechanical checks and convert Violations to LocalFinding."""
    # A rule of any type may hold a mechanical check; the runner runs only those checks.
    mechanical_rules = {k: v for k, v in rules.items() if v.execution == Execution.LOCAL}
    findings: list[LocalFinding] = []
    for v in run_mechanical_checks(
        run,
        mechanical_rules,
        project_dir,
        classified,
        scoped=scoped,
        project_checks=project_checks,
        exclusions=exclusions,
    ):
        file_path = v.location.rsplit(":", 1)[0] if ":" in v.location else v.location
        line = 0
        if ":" in v.location:
            with contextlib.suppress(ValueError):
                line = int(v.location.rsplit(":", 1)[1])
        findings.append(
            LocalFinding(
                file=file_path,
                line=line,
                severity=display_severity(v.severity.value),
                rule=v.rule_id,
                message=v.message,
                fix=v.fix,
                source="m_probe",
                check_id=v.check_id or "",
            )
        )
    return findings


def _has_deterministic_checks(rule: Rule) -> bool:
    """Whether the rule runs at least one deterministic check."""
    return any(c.type == "deterministic" for c in checks_run(rule.id, rule.checks, parent_rule_id(rule)))


def _min_lines_overrides(thresholds: Mapping[str, Mapping[str, int]]) -> dict[str, int]:
    """The per-rule `min_lines` thresholds the project's config sets."""
    overrides: dict[str, int] = {}
    for rule_id, args in thresholds.items():
        min_lines = args.get("min_lines")
        if isinstance(min_lines, int):
            overrides[rule_id] = min_lines
    return overrides


def _collect_deterministic_findings(
    rules: dict[str, Rule],
    project_dir: Path,
    instruction_files: list[Path],
    classified: list[ClassifiedFile],
    *,
    thresholds: Mapping[str, Mapping[str, int]],
    git_ignored: GitIgnored | None,
    expand_user: Callable[[str], str],
) -> list[LocalFinding]:
    """Run deterministic checks against matched target files.

    Uses property-based matching (deterministic_targets) so rules targeting specific
    scopes, formats, or other properties get the correct file set.
    Rules of any type are included if they contain deterministic checks.
    """
    min_lines_overrides = _min_lines_overrides(thresholds)
    skill_entries = skill_entry_paths(classified)
    findings: list[LocalFinding] = []
    for rule in rules.values():
        if rule.type != RuleType.DETERMINISTIC and not _has_deterministic_checks(rule):
            continue
        target_files = deterministic_targets(rule.match, instruction_files, classified, agnostic=rule.agent_agnostic)
        if not target_files:
            continue

        findings.extend(
            run_checks(
                [rule],
                project_dir,
                target_files,
                min_lines_overrides=min_lines_overrides,
                fix_by_rule={rule.id: rule.fix} if rule.fix else None,
                skill_entries=skill_entries,
                git_ignored=git_ignored,
                expand_user=expand_user,
            )
        )
    return findings


def _extend_with_generic(
    instruction_files: list[Path],
    classified: list[ClassifiedFile],
    generic_scanning: bool,
) -> list[Path]:
    """Append link-walked generic-class files so rules without explicit `match` see them."""
    effective = list(instruction_files)
    if not generic_scanning:
        return effective
    known = set(effective)
    for cf in classified:
        if cf.path not in known and cf.file_type == "generic":
            effective.append(cf.path)
            known.add(cf.path)
    return effective


def _loaded_files(instruction_files: list[Path], classified: list[ClassifiedFile]) -> list[Path]:
    """`instruction_files` without the ones classified `referenced`: a file named on the command line that no
    agent loads reaches the rules the way a file only a link reaches does, through its class."""
    referenced = {cf.path for cf in classified if cf.file_type == "referenced"}
    return [f for f in instruction_files if f not in referenced]


def _classify_agent_files(
    run: RunContext,
    project_dir: Path,
    instruction_files: list[Path],
    agent: str,
    config: ProjectConfig,
    *,
    skills: Mapping[str, str] | None = None,
    exclusions: RunExclusions | None = None,
    git_ignored: GitIgnored | None,
) -> list[ClassifiedFile]:
    """Classify `instruction_files` with `agent`'s file types, link-reached generic files included when
    the project's `config` turns `generic_scanning` on; a file `git_ignored` lists reads `vcs: gitignored`."""
    file_types = load_file_types(run.rules().file_type_documents(agent or "generic"), agent or "generic", config=config)
    return classify_files(
        project_dir,
        instruction_files,
        file_types,
        run,
        generic_scanning=config.generic_scanning,
        skills=skills,
        exclusions=exclusions,
        git_ignored=git_ignored,
    )


def run_m_probes(
    run: RunContext,
    project_dir: Path,
    instruction_files: list[Path],
    *,
    agent: str = "",
    scoped: bool = False,
    project_checks: str = "all",
    skills: Mapping[str, str] | None = None,
    exclusions: RunExclusions,
) -> list[LocalFinding]:
    """Run M-probe checks (mechanical + deterministic) against instruction files.

    When `scoped` is True (targeted check — capability/path/file scope),
    project-aggregate mechanical checks are skipped so they cannot misfire
    against a narrowed subset. `project_checks` is ``"defer"`` for a per-agent pass
    whose project-wide core checks run later over every file, and ``"only"`` for that
    later pass (project-wide checks alone). `skills` maps each file in a skill to its
    skill folder; when given, only those files are typed `skills`.
    """
    project = run.configured_root(project_dir)
    rules = load_rules(run, project=project, agent=agent)
    generic_scanning = project.config.generic_scanning
    classified = _classify_agent_files(
        run,
        project_dir,
        instruction_files,
        agent,
        project.config,
        skills=skills,
        exclusions=exclusions,
        git_ignored=run.git_ignored,
    )
    effective_files = _extend_with_generic(_loaded_files(instruction_files, classified), classified, generic_scanning)

    findings: list[LocalFinding] = []
    findings.extend(
        _collect_mechanical_findings(
            run,
            rules,
            project_dir,
            classified,
            scoped=scoped,
            project_checks=project_checks,
            exclusions=exclusions,
        )
    )
    if project_checks != "only":
        findings.extend(
            _collect_deterministic_findings(
                rules,
                project_dir,
                effective_files,
                classified,
                thresholds=project.config.rule_thresholds,
                git_ignored=run.git_ignored,
                expand_user=run.expand_user,
            )
        )

    findings.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.line))
    return findings


def _replaced_core_rules(
    run: RunContext, project: ConfiguredRoot, agent_ids: list[str], core_rules: dict[str, Rule]
) -> dict[str, set[str]]:
    """For each core rule an agent's own rule supersedes, the agents whose rule replaces it."""
    replaced_by: dict[str, set[str]] = {}
    for agent_id in agent_ids:
        for rule in load_rules(run, project=project, agent=agent_id).values():
            if rule.supersedes in core_rules:
                replaced_by.setdefault(rule.supersedes, set()).add(agent_id)
    return replaced_by


def _files_by_first_agent(
    run: RunContext,
    project_dir: Path,
    config: ProjectConfig,
    pairs: list[tuple[str, list[Path]]],
    *,
    skills: Mapping[str, str] | None,
    exclusions: RunExclusions,
) -> dict[Path, tuple[str, ClassifiedFile]]:
    """Each file the pairs name, classified by the first agent that lists it: path -> (agent, classified file)."""
    seen: dict[Path, tuple[str, ClassifiedFile]] = {}
    for agent_id, agent_files in pairs:
        for cf in _classify_agent_files(
            run,
            project_dir,
            agent_files,
            agent_id,
            config,
            skills=skills,
            exclusions=exclusions,
            git_ignored=run.git_ignored,
        ):
            seen.setdefault(cf.path, (agent_id, cf))
    return seen


def _project_wide_findings(
    run: RunContext,
    project_dir: Path,
    pairs: list[tuple[str, list[Path]]],
    *,
    scoped: bool = False,
    skills: Mapping[str, str] | None = None,
    exclusions: RunExclusions,
) -> list[LocalFinding]:
    """The core rules' project-wide checks over every pair's files, each classified by its own agent.

    A core rule that an agent's own rule replaces does not judge that agent's files: the
    agent's pass already reports them under the agent's rule.
    """
    project = run.configured_root(project_dir)
    rules = load_rules(run, project=project, agent="")
    seen = _files_by_first_agent(run, project_dir, project.config, pairs, skills=skills, exclusions=exclusions)
    replaced_by = _replaced_core_rules(run, project, [agent_id for agent_id, _ in pairs if agent_id], rules)
    groups: dict[frozenset[str], dict[str, Rule]] = {}
    for rule_id, rule in rules.items():
        groups.setdefault(frozenset(replaced_by.get(rule_id, ())), {})[rule_id] = rule
    return [
        finding
        for skipped_agents, group in groups.items()
        for finding in _collect_mechanical_findings(
            run,
            group,
            project_dir,
            [cf for owner, cf in seen.values() if owner not in skipped_agents],
            scoped=scoped,
            project_checks="only",
            exclusions=exclusions,
        )
    ]


def run_m_probes_over_pairs(
    run: RunContext,
    project_dir: Path,
    pairs: list[tuple[str, list[Path]]],
    *,
    scoped: bool = False,
    skills: Mapping[str, str] | None = None,
    exclusions: RunExclusions,
) -> list[LocalFinding]:
    """Run the M-probes once per ``(agent, its files)`` pair, with project-wide checks once.

    A check that judges the project as a whole (total size, file count) must see every
    in-scope file, so when several agents own files those core checks are held back from
    each agent's pass and run once over the union. Checks that judge one agent's own files,
    and agent-specific rules, stay in that agent's pass.
    """
    several = len(pairs) > 1
    mode = "defer" if several else "all"
    findings: list[LocalFinding] = []
    for agent_id, agent_files in pairs:
        findings.extend(
            run_m_probes(
                run,
                project_dir,
                agent_files,
                agent=agent_id,
                scoped=scoped,
                project_checks=mode,
                skills=skills,
                exclusions=exclusions,
            )
        )
    if several:
        findings.extend(
            _project_wide_findings(run, project_dir, pairs, scoped=scoped, skills=skills, exclusions=exclusions)
        )
    return findings


def run_content_quality_checks(
    run: RunContext,
    ruleset_map: RulesetMap | None,
    project_dir: Path,
    instruction_files: list[Path] | None = None,
    *,
    agent: str = "",
    exclusions: RunExclusions | None = None,
) -> list[LocalFinding]:
    """Run content-quality checks (type=content_query) against RulesetMap atoms.

    Atom queries are dispatched against files matching each rule's `match`
    field, using classified file properties from the agent config.
    """
    if ruleset_map is None:
        return []

    project = run.configured_root(project_dir)
    rules = load_rules(run, project=project, agent=agent)

    # Classify files so content_checker can respect rule.match targeting
    classified: list[ClassifiedFile] = []
    if instruction_files:
        classified = _classify_agent_files(
            run,
            project_dir,
            instruction_files,
            agent,
            project.config,
            skills=skill_membership(ruleset_map),
            exclusions=exclusions,
            git_ignored=run.git_ignored,
        )

    return run_content_checks(ruleset_map, rules, classified)
