"""The surface-agnostic post-lint assemble spine shared by the CLI and MCP surfaces.

Both the CLI ``ails check`` flow and the MCP ``validate`` tool run the same tail of
the pipeline once the server lint has returned: fold memory-index validation, compute
the capability level, merge local + server findings, then apply inline suppressions and
surface-scoped mutations. Carrying that tail in two places let the surfaces drift — the
MCP path skipped memory validation (drift surface 1) and never threaded the level (drift
surface 3). This module is the single implementation both surfaces call, so those two
surfaces are closed by construction.

Surface-specific concerns stay with the caller: the CLI keeps display-path filtering,
timing, render, and heal; the MCP shell keeps its own server-lint calling convention and
the response envelope. Only the surface-agnostic assemble tail lives here.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

from reporails_cli.core.discovery.exclusions import leaves_out
from reporails_cli.core.discovery.features import detect_features_filesystem
from reporails_cli.core.discovery.walk import safe_resolve
from reporails_cli.core.lint.memory_checks import validate_memory_files
from reporails_cli.core.lint.suppression import (
    apply_config_listing,
    apply_rule_set,
    apply_suppressions,
    apply_surface_mutations,
    resolve_finding_path,
)
from reporails_cli.core.mapper.inspect import file_type_of, load_registry
from reporails_cli.core.mapper.parse import holds_position
from reporails_cli.core.mapper.skills import skill_membership, skill_slot_folders, skill_type
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import AssembleInputs
from reporails_cli.core.platform.dto.platform import CombinedResult
from reporails_cli.core.platform.dto.results import ConfiguredRoot
from reporails_cli.core.platform.policy.dependencies import drop_dependent_findings
from reporails_cli.core.platform.policy.levels import determine_level_from_gates
from reporails_cli.core.platform.policy.local_entries import local_entries
from reporails_cli.core.platform.policy.rule_sets import convention_check_ids, rule_dependencies, whole_run_check_ids
from reporails_cli.core.platform.rules.registry import (
    file_level_check_ids,
    load_rules,
    registry_rule_ids,
    structural_rule_ids,
)
from reporails_cli.core.platform.rules.rules_query import load_all_rules, rule_title
from reporails_cli.core.platform.runtime.merger import (
    collapse_same_secret,
    drop_findings,
    merge_results,
    normalize_finding_path,
    stamp_conventions,
    stamp_local_tiers,
    stamp_served_tiers,
)

if TYPE_CHECKING:
    from reporails_cli.core.platform.contract.json_value import JsonObject
    from reporails_cli.core.platform.dto.diagnostics import Diagnostic, FindingItem, RulesetReport
    from reporails_cli.core.platform.dto.discovery import RunExclusions
    from reporails_cli.core.platform.dto.models import LocalEntry, LocalFinding, Rule
    from reporails_cli.core.platform.dto.ruleset import Atom, RulesetMap


def assemble_result(run: RunContext, inp: AssembleInputs, exclusions: RunExclusions | None = None) -> CombinedResult:
    """Fold memory findings + level, merge local + server findings, suppress and mutate.

    Returns the merged ``CombinedResult`` after inline suppressions and surface-scoped
    mutations, with a secret reported by both credential rules on one line kept once, the
    composable remediation ``workflow`` attached (``None`` when the server withheld it), the
    workflow's grade stamped on each local finding it serves and the reply's grade stamped on
    each other local finding it names. A finding the reply does not grade, and every finding of
    an offline run, carries no grade. Memory validation runs whenever a ruleset map is present,
    and the computed level is always threaded onto the merged result. `exclusions` is what the run left out: a
    capability folder it names is not counted as present, and an import from a left-out file is flagged.
    """

    lint_result = inp.lint_result
    memory_findings: list[LocalFinding] = []
    if inp.ruleset_map is not None:
        memory_findings = validate_memory_files(inp.ruleset_map.files, inp.scan_root)

    features = detect_features_filesystem(run, inp.scan_root, agents=inp.filter_agents, exclusions=exclusions)
    level = determine_level_from_gates(features)

    all_client_findings = inp.content_findings + inp.client_findings + memory_findings
    report = lint_result.report if lint_result else None
    if report is not None and inp.ruleset_map is not None:
        report = name_imported_instructions(run, report, inp.ruleset_map, inp.scan_root)

    def _attach(merged: CombinedResult) -> CombinedResult:
        merged = replace(
            merged,
            hooks=features.hooks,
            omissions=replace(merged.omissions, excluded_imported=_imports_left_out(inp, exclusions)),
        )
        return replace(
            merged,
            reply=replace(merged.reply, notices=inp.notices),
            omissions=replace(
                merged.omissions, not_evaluated=_relative_pairs(inp.not_evaluated, inp.scan_root, run.home().user_home)
            ),
        )

    merged = merge_results(
        run,
        inp.m_findings,
        all_client_findings,
        report,
        hints=lint_result.hints if lint_result else (),
        cross_file_coordinates=lint_result.cross_file_coordinates if lint_result else (),
        project_root=inp.scan_root,
        tier=lint_result.tier if lint_result else "",
    )
    merged = replace(merged, level=level)
    # The workflow goes on first, so the rule set and the suppressions the author wrote apply to what it lists too.
    if lint_result is not None and lint_result.workflow is not None:
        merged = replace(merged, reply=replace(merged.reply, workflow=lint_result.workflow))
    rules = _run_rules(run, inp)
    result = stamp_served_tiers(_reported(run, inp, rules, merged, _attach), inp.scan_root, home=run.home().user_home)
    # After the served tiers, so a config file's findings keep the tier their row carried.
    result = apply_config_listing(run, result, inp.scan_root, inp.project_config.heal_exclude)
    result = stamp_local_tiers(
        result, report.local_tiers if report is not None else (), inp.scan_root, home=run.home().user_home
    )
    result = stamp_conventions(result, convention_check_ids(rules))
    return replace(result, stats=replace(result.stats, agents=_rule_agents(inp)))


def with_exclusions(result: CombinedResult, exclusions: tuple[tuple[str, ...], tuple[str, ...]]) -> CombinedResult:
    """`result` stating the `(folders, file globs)` the run left out."""
    dirs, files = exclusions
    return replace(
        result,
        omissions=replace(
            result.omissions,
            excluded_dirs=dirs,
            excluded_files=files,
            excluded_imported=result.omissions.excluded_imported and bool(dirs or files),
        ),
    )


def _imported_source(atom: Atom) -> str:
    """The path an atom's imported text comes from, next to the importing file's real location."""
    return str(os.path.normpath(safe_resolve(Path(atom.file_path)).parent / atom.imported_from))


def _imports_left_out(inp: AssembleInputs, exclusions: RunExclusions | None) -> bool:
    """True when an instruction in a checked file comes from a file the run left out."""
    if exclusions is None or inp.ruleset_map is None:
        return False
    sources = {_imported_source(atom) for atom in inp.ruleset_map.atoms if atom.imported_from}
    return any(leaves_out(exclusions, inp.scan_root / source) for source in sources)


def _relative_pairs(pairs: tuple[tuple[str, str], ...], scan_root: Path, home: Path) -> tuple[tuple[str, str], ...]:
    """`pairs` with each file given project-relative, as findings are; repeats dropped, order kept."""

    return tuple(dict.fromkeys((rule, normalize_finding_path(file, scan_root, home=home)) for rule, file in pairs))


# How long a quoted instruction may run in a finding that names where it is written.
_QUOTE_MAX_CHARS = 80


def _imported_note(atom: Atom, scan_root: Path, home: Path) -> str:
    """` (from docs/style.md:7: "Keep the diff small.")` — where an imported instruction is written."""

    where = normalize_finding_path(Path(_imported_source(atom)).as_posix(), scan_root, home=home)
    text = " ".join(atom.text.split())
    quote = text if len(text) <= _QUOTE_MAX_CHARS else text[: _QUOTE_MAX_CHARS - 1].rstrip() + "…"
    return f' (from {where}:{atom.imported_line}: "{quote}")'


def _imported_atoms(ruleset_map: RulesetMap, scan_root: Path, home: Path) -> dict[tuple[str, int], Atom]:
    """The instructions `@path` imports bring in, by their file and place in it."""

    return {
        (normalize_finding_path(a.file_path, scan_root, home=home), a.position_index): a
        for a in ruleset_map.atoms
        if a.imported_from and holds_position(a)
    }


def imported_places(ruleset_map: RulesetMap, scan_root: Path, home: Path) -> dict[tuple[str, int], tuple[str, int]]:
    """Where each imported instruction is written: its importing file and place -> (imported file, line there)."""
    return {key: (a.imported_from, a.imported_line) for key, a in _imported_atoms(ruleset_map, scan_root, home).items()}


def name_imported_instructions(
    run: RunContext, report: RulesetReport, ruleset_map: RulesetMap, scan_root: Path
) -> RulesetReport:
    """A finding on an instruction an `@path` import brings in names where it is written.

    Such an instruction has no line of its own in the importing file, so the finding
    points at the `@path` line; its message gains the imported file, the line there and
    the instruction's words. Matched by the instruction's place in its file, so two
    imported instructions under one `@path` line each name their own line.
    """

    home = run.home().user_home
    imported = _imported_atoms(ruleset_map, scan_root, home)
    if not imported:
        return report

    def _named(d: Diagnostic) -> Diagnostic:
        atom = None if d.pi is None else imported.get((normalize_finding_path(d.file, scan_root, home=home), d.pi))
        return (
            d
            if atom is None
            else replace(d, message=(d.message or rule_title(run, d.rule)) + _imported_note(atom, scan_root, home))
        )

    per_file = tuple(replace(fa, diagnostics=tuple(_named(d) for d in fa.diagnostics)) for fa in report.per_file)
    return replace(report, per_file=per_file)


def reported_local_findings(run: RunContext, inp: AssembleInputs) -> tuple[FindingItem, ...]:
    """The local findings as they will be reported, before any server lint.

    Memory-index validation is folded in, and the same rule-set filter, inline suppressions,
    surface-scoped mutations and same-secret collapse the assembled result applies are applied here.
    """

    memory_findings: list[LocalFinding] = []
    if inp.ruleset_map is not None:
        memory_findings = validate_memory_files(inp.ruleset_map.files, inp.scan_root)
    merged = merge_results(
        run,
        inp.m_findings,
        inp.content_findings + inp.client_findings + memory_findings,
        None,
        project_root=inp.scan_root,
    )
    return tuple(_reported(run, inp, _run_rules(run, inp), merged).findings)


def _run_rules(run: RunContext, inp: AssembleInputs) -> dict[str, Rule]:
    """The rules the run resolves across its agents, rule packages included."""
    rules: dict[str, Rule] = {}
    root = ConfiguredRoot(inp.scan_root, inp.project_config)
    for agent in _rule_agents(inp):
        rules.update(load_rules(run, project=root, agent=agent))
    return rules


def _reported(
    run: RunContext,
    inp: AssembleInputs,
    rules: dict[str, Rule],
    merged: CombinedResult,
    attach: Callable[[CombinedResult], CombinedResult] = lambda r: r,
) -> CombinedResult:
    """`merged` as it is reported: only the run's rules, dependents dropped, directives and surfaces applied.

    The rules the run resolves (disabled rules, an agent's excludes, capability gating and
    supersession applied) filter every producer's findings once. `attach` adds what the
    assembled result carries before the directives apply.
    A secret reported by both credential rules on one line is kept once, after the directives,
    so ignoring either credential rule on a line keeps the other's finding.
    """

    known = frozenset(r.id for r in load_all_rules(run))
    result = apply_rule_set(merged, rules.keys(), known, project_root=inp.scan_root, home=run.home().user_home)
    result = attach(_drop_dependent(result, rules))
    imported = (
        imported_places(inp.ruleset_map, inp.scan_root, run.home().user_home) if inp.ruleset_map is not None else None
    )
    result = apply_suppressions(run, result, project_root=inp.scan_root, imported=imported)
    if rules:
        result = apply_surface_mutations(run, result, rules, project_root=inp.scan_root)
    return collapse_same_secret(result)


def _local_finding_type_resolver(
    run: RunContext, inp: AssembleInputs, registry: dict[str, JsonObject]
) -> Callable[[str], str]:
    """A `path -> type` lookup for `lint_request_local`'s local findings.

    The ruleset map's own records carry each path's type (a skill's supporting file included),
    so a mapped path keeps its record's type. A path the map does not carry takes its file
    type, and stays `skills` only when it sits at or below a recorded skill folder or is exactly a skill slot folder
    (a folder with no `SKILL.md`; its other files stay plain).
    """

    ruleset_files = inp.ruleset_map.files if inp.ruleset_map is not None else ()
    skill_folders = {Path(f) for f in (skill_membership(inp.ruleset_map) or {}).values()}
    slot_folders = skill_slot_folders(inp.ruleset_map, inp.scan_root, run) if inp.ruleset_map is not None else set()
    type_by_path: dict[Path, str] = {safe_resolve(Path(f.path)): f.type for f in ruleset_files}

    def _typed(path: str) -> str:
        p = Path(path)
        mapped = type_by_path.get(safe_resolve(p))
        if mapped is not None:
            return str(mapped)
        if p in slot_folders:
            return "skills"
        return skill_type(file_type_of(p, inp.scan_root, registry, run), p, skill_folders)

    return _typed


def _rule_agents(inp: AssembleInputs) -> tuple[str, ...]:
    """The agents whose rules ran: the run's own agent list, or the effective agent alone."""
    return inp.rule_agents or (inp.effective_agent,)


def _drop_dependent(result: CombinedResult, rules: dict[str, Rule]) -> CombinedResult:
    """Drop the findings covered by a rule they depend on, judged on the findings as detected."""

    kept = drop_dependent_findings(result.findings, rule_dependencies(rules), whole_run_check_ids(rules))
    return drop_findings(result, kept)


def _structural_ids(run: RunContext, inp: AssembleInputs) -> frozenset[str]:
    """The bundled structural rule ids across the agents whose rules ran (bundled rules only)."""

    return frozenset().union(*(structural_rule_ids(run, a) for a in _rule_agents(inp)))


def lint_request_local(run: RunContext, inp: AssembleInputs) -> tuple[list[LocalEntry], int]:
    """The local findings the diagnostics request carries, and the structural-rule total.

    One entry per reported local finding (see `reported_local_findings`). The rule-id sets are
    resolved under every agent whose rules ran, so a finding under an agent's own rule is sent,
    and an agent rule that supersedes a core structural rule counts under the id the finding
    carries.
    """

    agents = _rule_agents(inp)
    structural_ids = _structural_ids(run, inp)
    registry = load_registry(run)

    def _absolute(rel: str) -> str:
        path = resolve_finding_path(rel, inp.scan_root, run.home().user_home)
        return path.as_posix() if path is not None else rel

    entries = local_entries(
        reported_local_findings(run, inp),
        frozenset().union(*(file_level_check_ids(run, a) for a in agents)),
        frozenset().union(*(registry_rule_ids(run, a) for a in agents)),
        _absolute,
        _local_finding_type_resolver(run, inp, registry),
    )
    return entries, len(structural_ids)
