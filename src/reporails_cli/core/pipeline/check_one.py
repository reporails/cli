"""Check one path: which files a run covers, the local checks, the server lint and the merged result.

The decisions behind an interface's "check this path" call: whether the rules are installed, whether the
path exists, which agent and files a run covers, whether the model set is ready, the M-probes and content and
client checks, the server lint and the shared assemble spine. A caller gets a typed `CheckRun` or a `Refusal`
naming why nothing was checked, and words the reply itself; no formatter or interface is imported here.
"""

from __future__ import annotations

import logging
from dataclasses import replace
from pathlib import Path

from reporails_cli.core.classify.generic_type import standalone_files
from reporails_cli.core.discovery.agents import agent_for_named_file, get_known_agents
from reporails_cli.core.discovery.project_root import user_level_agent_dir
from reporails_cli.core.discovery.walk import file_under_target, is_markdown_file, own_name_spellings, safe_resolve
from reporails_cli.core.lint.client_checks import run_client_checks
from reporails_cli.core.lint.regex.not_evaluated import not_evaluated_scope
from reporails_cli.core.lint.rule_runner import run_content_quality_checks, run_m_probes_over_pairs
from reporails_cli.core.mapper.model_manifest import ModelFetchError, get_models_path, models_present
from reporails_cli.core.mapper.models import Models
from reporails_cli.core.mapper.skills import skill_membership
from reporails_cli.core.pipeline.agent_listing import is_listed_file, listed_spelling, single_file_set
from reporails_cli.core.pipeline.assemble import assemble_result, lint_request_local, with_exclusions
from reporails_cli.core.pipeline.mapping import (
    agent_file_pairs,
    apply_generic_scan,
    discover_scope,
    map_instruction_files,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.http_get import HttpGet
from reporails_cli.core.platform.dto.diagnostics import FindingItem, FunnelError, LintResponse, LintResult, Notice
from reporails_cli.core.platform.dto.discovery import DetectedAgent, RunExclusions
from reporails_cli.core.platform.dto.models import LocalFinding
from reporails_cli.core.platform.dto.pipeline import (
    NO_NAMED_PATHS,
    AssembleInputs,
    CheckRun,
    Discovered,
    LeftOut,
    MapStamp,
    NamedPaths,
    Refusal,
    Scope,
)
from reporails_cli.core.platform.dto.platform import CombinedResult
from reporails_cli.core.platform.dto.ports import DaemonTransport, LintService
from reporails_cli.core.platform.dto.results import MapperConfig, ProjectConfig
from reporails_cli.core.platform.dto.ruleset import RulesetMap
from reporails_cli.core.platform.runtime.merger import normalize_finding_path

logger = logging.getLogger(__name__)

# The `(M-probe, content, client)` findings of one local pass.
LocalFindings = tuple[list[LocalFinding], list[LocalFinding], list[LocalFinding]]


def rules_missing_message(run: RunContext) -> str:
    """The sentence for a rules folder with no `core` rules: a broken install or a `framework_path` setting
    that points at a folder without them."""
    return (
        f"The rules folder {run.rules_root()} has no `core` rules. The rules ship with the "
        "package: reinstall reporails-cli, or, if the config sets `framework_path`, point it "
        "at a folder that holds them or remove the setting."
    )


def resolve_scan_target(run: RunContext, target: Path, project_root: Path) -> tuple[Path, Path | None]:
    """Map a target to `(scan_root, single_file)` for a run in `project_root`.

    A file inside `project_root` is checked in that project; a file outside it roots at its own folder.
    A folder outside `project_root`, or `project_root` itself, roots at itself; a folder inside it stays
    in the project, scoped to that folder by the caller. A linked file named inside the project or under
    a user-level agent folder keeps its own path as the `single_file` (its content is read through the
    link); a linked file named elsewhere is the file it links to. The user-level agent folders are the ones
    under `run`'s home folder.
    """

    if target.is_file() and target.is_symlink():
        in_place = [
            p
            for p in own_name_spellings(target)
            if p.is_relative_to(project_root) or user_level_agent_dir(run, p) is not None
        ]
        target = in_place[0] if in_place else safe_resolve(target)
    user_dir = user_level_agent_dir(run, target)
    if user_dir is not None:
        return user_dir, target if target.is_file() else None
    if target.is_file():
        return (project_root if target.is_relative_to(project_root) else target.parent), target
    return (project_root if target != project_root and target.is_relative_to(project_root) else target), None


def is_folder_in_project(run: RunContext, target: Path, project_root: Path) -> bool:
    """True when `target` names an existing folder inside `project_root` other than the project itself: a run on
    it stays in the project and covers the folder alone."""

    scan_root, single_file = resolve_scan_target(run, target, project_root)
    return target.is_dir() and single_file is None and target != scan_root and target.is_relative_to(scan_root)


def is_targeted_run(scan_root: Path, project_root: Path, *, single_file: Path | None, narrowed: bool) -> bool:
    """True when a run covers named paths rather than the whole project: it roots away from `project_root`, checks
    a single file, or is narrowed to named files or folders. A targeted run skips the project-aggregate checks
    (a total-bytes or file-count bound)."""

    return scan_root != project_root or single_file is not None or narrowed


def is_checked_single_file(run: RunContext, single_file: Path, target: Path) -> bool:
    """True when a run on the one named `single_file` checks it: a markdown file, or a file an agent loads under
    `target`. A named file that is neither is listed as not checked."""

    return is_markdown_file(single_file) or is_listed_file(run, single_file, target)


def discover_files(
    run: RunContext,
    target: Path,
    single_file: Path | None = None,
    named: NamedPaths = NO_NAMED_PATHS,
    *,
    follow_links: bool = True,
) -> Discovered | Refusal:
    """Detect agents and discover instruction files.

    Returns the `Discovered` set on success, or a `Refusal` when there is nothing to lint: `unknown_agent`
    for a misconfigured `default_agent` (mirroring the CLI's `_validate_agent`), or `empty_project` when
    discovery legitimately comes up empty. An empty set is not an error: an AGENTS.md-only project under a
    `default_agent: claude` misconfiguration, or a rules-only tree with no distinctive main file, reports
    "nothing to find" exactly as the CLI does.

    `target` is the discovery root (a directory). Discovery narrows against the resolved agent set after
    the exclusions, not the raw detected list. When `generic_scanning` is on, the `@`-import-reached files
    join the discovered set. When `single_file` is given, in the spelling `listed_spelling` decided, the
    validated set is that one file, kept whatever is excluded, while agents resolve against `target`, and
    `named` is ignored. Otherwise `named` holds
    files the caller named, which stay in the set whatever is excluded. `follow_links=False` leaves the link walk
    to the caller, which reads it over the files it narrows the set to.
    """

    config = run.project_config(target)
    normalized_agent = (config.default_agent or "").lower().strip()
    if normalized_agent and normalized_agent not in get_known_agents(run):
        return Refusal("unknown_agent", f"Unknown agent: {normalized_agent}", agent=normalized_agent)

    # A `single_file` target always resolves (its own existence is checked by the caller); only
    # the whole-project scan can legitimately come up with nothing to lint. The whole-project
    # scan includes each agent's config surfaces (hooks, permissions, MCP declarations, plugin
    # manifests) alongside its instruction and rule files, matching `ails check`'s own scope.
    agent = (
        config.default_agent
        if single_file is None
        else agent_for_named_file(run, target, single_file, config.default_agent)
    )
    found = discover_scope(
        run,
        target,
        agent,
        None,
        None,
        scan_files=single_file is None,
        named=NamedPaths(frozenset({single_file})) if single_file is not None else named,
    )
    instruction_files = (
        found.files
        if single_file is None
        else single_file_set(run, single_file, single_file, found.filtered, target)
        if is_checked_single_file(run, single_file, target)
        else []
    )
    if not instruction_files:
        return Refusal("empty_project", f"No instruction files found in {target}", target, found.excluded)

    import_extra, file_type_by_path = apply_generic_scan(
        run,
        target,
        instruction_files,
        found.effective_agent,
        generic_scanning=config.generic_scanning and follow_links,
        targeted=single_file is not None,
        exclusions=found.exclusions,
    )
    if import_extra:
        instruction_files = list(instruction_files) + import_extra
    return Discovered(
        found.filtered,
        found.effective_agent,
        instruction_files,
        file_type_by_path,
        LeftOut(found.excluded, found.exclusions),
        config,
    )


def build_map(
    run: RunContext,
    target: Path,
    instruction_files: list[Path],
    mapper: MapperConfig,
    filter_agents: list[DetectedAgent] | None = None,
    *,
    daemon: DaemonTransport,
    models: Models,
    standalone: frozenset[Path],
) -> tuple[RulesetMap | None, str | None]:
    """Build the ruleset map via the shared warm path, so a long-lived process reuses a warm model
    instead of loading one on every call.

    Never spawns a background process from here: a caller inside a multi-threaded process can leave a
    new process holding a half-initialized copy of an already-loaded model. It attaches to an
    already-running background helper when one answers, else maps in-process.

    `filter_agents` (the caller's already-resolved `resolve_agent_filters` `filtered` list) is forwarded so
    the file records carry the same corrected agent attribution as the CLI (`map_instruction_files`'s
    `stamp_file_agents`).

    Returns `(ruleset_map, error)`: `error` is `None` on success, else the swallowed exception's own text
    (`"<ExceptionType>: <message>"`), logged here and handed back so a caller can say WHY the map came back
    empty instead of only a bare `None`.
    """
    try:
        return (
            map_instruction_files(
                run,
                target,
                list(instruction_files),
                stamp=MapStamp(filter_agents, standalone),
                mapper=mapper,
                daemon=daemon,
                models=models,
            ),
            None,
        )
    except (ImportError, RuntimeError) as exc:
        logger.warning("Mapper unavailable: %s", exc)
        return None, f"{type(exc).__name__}: {exc}"


def build_scope_map(
    run: RunContext, scope: Scope, daemon: DaemonTransport, models: Models
) -> tuple[RulesetMap | None, str | None]:
    """`build_map` over a scope's files."""

    return build_map(
        run,
        scope.scan_root,
        scope.instruction_files,
        scope.config.mapper,
        scope.filter_agents,
        daemon=daemon,
        models=models,
        standalone=standalone_files(scope.left_out.exclusions),
    )


def model_refusal(run: RunContext, fetch: HttpGet) -> Refusal | None:
    """Make the model set available (downloading it once); a `Refusal` if it is not.

    While a download already runs in this process (the server's launch-time fetch), answer
    `model_downloading` at once instead of blocking the call on it.
    """

    from reporails_cli.core.mapper import (  # pylint: disable=import-outside-toplevel  # startup: the model fetch loads off the MCP handshake path
        model_fetch,
    )
    from reporails_cli.core.mapper.model_store import (  # pylint: disable=import-outside-toplevel  # startup: the model fetch loads off the MCP handshake path
        ensure_models_available,
    )

    if models_present(get_models_path(run)):
        return None
    if model_fetch.download_in_progress(run):
        return Refusal(
            "model_downloading",
            "The model files are still downloading; try again shortly.",
        )
    try:
        ensure_models_available(fetch, run)
    except ModelFetchError as exc:
        return Refusal("model_unavailable", str(exc))
    return None


def _narrow_discovery(
    run: RunContext, discovery: Discovered, scan_root: Path, target: Path, narrow: frozenset[Path]
) -> Discovered | Refusal:
    """`discovery` cut to the instruction files under `target` (and under one of the `narrow` paths when there are
    any), plus the files they import; the refusal when none is left."""
    inside = [
        f
        for f in discovery.instruction_files
        if (target == scan_root or file_under_target(f, target))
        and (not narrow or any(file_under_target(f, n) for n in narrow))
    ]
    if not inside:
        return Refusal("empty_project", f"No instruction files found in {target}", target, discovery.left_out.record)
    import_extra, file_type_by_path = apply_generic_scan(
        run,
        scan_root,
        inside,
        discovery.effective_agent,
        generic_scanning=discovery.config.generic_scanning,
        targeted=True,
        exclusions=discovery.left_out.exclusions,
    )
    inside = inside + [f for f in import_extra if f not in inside]
    return Discovered(
        discovery.filter_agents,
        discovery.effective_agent,
        inside,
        file_type_by_path,
        discovery.left_out,
        discovery.config,
    )


def scope_for_path(
    path: str,
    project_root: Path,
    named: NamedPaths = NO_NAMED_PATHS,
    *,
    run: RunContext,
    fetch: HttpGet,
) -> Scope | Refusal:
    """The files a check at `path` covers, or why there is nothing to check.

    A `path` inside `project_root` is checked in that folder's
    project, a directory narrowing it to the files under it. A `path` outside it roots at itself (a
    directory) or at its own folder (a file). For a directory `path`, `named` holds files the caller named,
    which are checked whatever is excluded; for a file `path` it is ignored. `named.narrow` holds the named files
    and folders a directory run covers alone, as `ails check <paths>` covers only them. The refusal is `rules_missing`,
    `path_not_found`, `unknown_agent`, `empty_project` or a model set that is not ready.
    """
    if not run.is_initialized():
        return Refusal("rules_missing", rules_missing_message(run))
    given = Path(path)
    target = given if given.is_file() and given.is_symlink() else given.resolve()
    if not target.exists():
        return Refusal("path_not_found", f"Path not found: {target}")
    scan_root, single_file = resolve_scan_target(run, target, project_root)
    if single_file is not None:
        single_file = listed_spelling(run, single_file, scan_root)
    in_folder = is_folder_in_project(run, target, project_root)
    narrows = in_folder or (single_file is None and bool(named.narrow))
    discovery = discover_files(run, scan_root, single_file=single_file, named=named, follow_links=not narrows)
    if isinstance(discovery, Refusal):
        return discovery
    model_error = model_refusal(run, fetch)
    if model_error is not None:
        return model_error
    if narrows:
        discovery = _narrow_discovery(run, discovery, scan_root, target, named.narrow)
        if isinstance(discovery, Refusal):
            return discovery
    narrowed = single_file is None and (in_folder or bool(named.narrow) or bool(named.files))
    targeted = is_targeted_run(scan_root, project_root, single_file=single_file, narrowed=narrowed)
    return Scope(scan_root, single_file, *discovery, targeted=targeted)


def display_score(
    result: CombinedResult, target: Path | None = None, scan_root: Path | None = None, *, home: Path
) -> float | None:
    """A single-file run's own per-file display score: the `per_file_analysis` entry whose normalized path
    IS `target`, falling back to the run's aggregate quality score only when `target` has no entry (never
    the first entry blindly: with `generic_scanning` on, `@`-imported files join the scored set, so entry 0
    is not reliably the target's). `None` when neither is scored. `target=None` keeps the first-entry
    fallback, for a caller with no specific file to match."""

    per_file = result.per_file_analysis
    if target is not None:
        target_key = normalize_finding_path(str(target), scan_root, home=home)
        match = next(
            (fa for fa in per_file if normalize_finding_path(fa.file, scan_root, home=home) == target_key), None
        )
        if match is not None and match.display_score is not None:
            return float(match.display_score)
    elif per_file and per_file[0].display_score is not None:
        return float(per_file[0].display_score)
    quality = result.quality
    if quality is not None and quality.display_score is not None:
        return float(quality.display_score)
    return None


def _agent_file_pairs(
    scan_root: Path,
    instruction_files: list[Path],
    filter_agents: list[DetectedAgent],
    effective_agent: str,
    explicit: bool,
) -> list[tuple[str, list[Path]]]:
    """The shared `core.pipeline.mapping.agent_file_pairs` split: whether the agent is explicit can only
    come from the project's `default_agent` (a call has no per-run `--agent`-style override the way the CLI
    has one)."""

    return agent_file_pairs(
        instruction_files, filter_agents, scan_root, explicit=explicit, effective_agent=effective_agent
    )


def _checks_over_pairs(
    scan_root: Path,
    pairs: list[tuple[str, list[Path]]],
    ruleset_map: RulesetMap | None,
    scoped: bool,
    exclusions: RunExclusions,
    *,
    run: RunContext,
) -> LocalFindings:
    """Run M-probes + content/client checks over the `(agent, its files)` pairs, returning
    `(m_findings, content_findings, client_findings)`.

    `scoped` is `Scope.targeted`, decided by `is_targeted_run`: True for a run that covers named paths, so
    project-aggregate mechanical checks (e.g. total-bytes / file-count bounds) are skipped.

    The pairs come from the SAME `agent_file_pairs` split the CLI check flow uses: a native file runs its
    owner's rules, an unowned file runs the core rules only, so a check reports identical
    `(rule, file, line)` triples to `ails check` for the same tree.
    """

    skills = skill_membership(ruleset_map)
    m_findings = run_m_probes_over_pairs(run, scan_root, pairs, scoped=scoped, skills=skills, exclusions=exclusions)
    content_findings: list[LocalFinding] = []
    for agent_id, agent_files in pairs:
        if ruleset_map:
            content_findings.extend(
                run_content_quality_checks(
                    run, ruleset_map, scan_root, agent_files, agent=agent_id, exclusions=exclusions
                )
            )
    client_findings = run_client_checks(ruleset_map) if ruleset_map else []
    return m_findings, content_findings, client_findings


def _server_lint(run: RunContext, inputs: AssembleInputs, lint: LintService) -> LintResponse | None:
    """Send the reported local findings to the server and return the `LintResponse`.

    `.result` is None when offline. Returning the whole response (not just `.result`) lets the caller also
    read `.funnel_error`: a server-side rejection (rate limit, payload/atom cap, project limit) that must
    not read like a network outage. None when nothing was mapped.
    """

    if not inputs.ruleset_map:
        return None
    local, structural_required = lint_request_local(run, inputs)
    return lint.lint(inputs.ruleset_map, local, structural_required, root=inputs.scan_root, home=run.home().user_home)


def _server_lint_result(
    run: RunContext, inputs: AssembleInputs, lint: LintService
) -> tuple[LintResult | None, FunnelError | None, tuple[Notice, ...]]:
    """Run `_server_lint` and split its response into `(lint_result, funnel_error, notices)`: `(None,
    None, ())` when nothing was mapped (offline / no ruleset)."""
    response = _server_lint(run, inputs, lint)
    if response is None:
        return None, None, ()
    return response.result, response.funnel_error, lint.visible_notices(response.notices)


def _assemble_inputs(
    scan_root: Path,
    effective_agent: str,
    filter_agents: list[DetectedAgent],
    ruleset_map: RulesetMap | None,
    local: LocalFindings,
    *,
    project_config: ProjectConfig,
    rule_agents: tuple[str, ...],
    not_evaluated: tuple[tuple[str, str], ...],
) -> AssembleInputs:
    """The inputs of the assemble spine for the local findings, before any server lint."""
    m_findings, content_findings, client_findings = local
    return AssembleInputs(
        m_findings=m_findings,
        content_findings=content_findings,
        client_findings=client_findings,
        ruleset_map=ruleset_map,
        scan_root=scan_root,
        filter_agents=filter_agents,
        effective_agent=effective_agent,
        lint_result=None,
        project_config=project_config,
        rule_agents=rule_agents,
        not_evaluated=not_evaluated,
    )


def _assemble(
    run: RunContext, inputs: AssembleInputs, exclusions: RunExclusions, lint: LintService
) -> tuple[CombinedResult, FunnelError | None]:
    """Server-lint the local findings, then run the shared assemble spine. Returns `(result, funnel_error)`."""
    lint_result, funnel_error, notices = _server_lint_result(run, inputs, lint)
    return assemble_result(run, replace(inputs, lint_result=lint_result, notices=notices), exclusions), funnel_error


def check_and_assemble(
    run: RunContext, scope: Scope, ruleset_map: RulesetMap | None, *, lint: LintService
) -> tuple[CombinedResult, FunnelError | None]:
    """Run the local checks over `scope` and the lint service, and return the assembled combined result
    together with an optional `FunnelError`. A single-file scope runs its probes on that file only."""
    scan_root, effective_agent, filter_agents, left_out = (
        scope.scan_root,
        scope.effective_agent,
        scope.filter_agents,
        scope.left_out,
    )
    pairs = _agent_file_pairs(
        scan_root, scope.instruction_files, filter_agents, effective_agent, bool(scope.config.default_agent)
    )
    with not_evaluated_scope() as unfinished:
        local = _checks_over_pairs(scan_root, pairs, ruleset_map, scope.targeted, left_out.exclusions, run=run)

    inputs = _assemble_inputs(
        scan_root,
        effective_agent,
        filter_agents,
        ruleset_map,
        local,
        project_config=run.project_config(scan_root),
        rule_agents=tuple(dict.fromkeys(agent_id for agent_id, _ in pairs)),
        not_evaluated=tuple(unfinished),
    )
    result, funnel_error = _assemble(run, inputs, left_out.exclusions, lint)
    return with_exclusions(result, left_out.record), funnel_error


def check_scope(run: RunContext, scope: Scope, lint: LintService, daemon: DaemonTransport, models: Models) -> CheckRun:
    """Run M-probes + content/client checks over a scope's files and assemble the result.

    Regime and surface health key against `scope.scan_root` (the checked path), not the server cwd.
    Level determination, merge, and post-merge suppression/mutation run through the shared
    `core/pipeline/assemble` spine, so every caller picks up the capability-level coverage the CLI check
    flow has. A targeted run (`scope.targeted`: a single file, named files or folders) scopes the mechanical
    M-probes with the project-aggregate checks skipped; `file_score` is computed for a single file only.
    A server funnel rejection rides on `funnel_error`; a mapper failure (`ruleset_map` `None`) names its
    cause in `mapper_error`.
    """

    ruleset_map, mapper_error = build_scope_map(run, scope, daemon, models)
    result, funnel_error = check_and_assemble(run, scope, ruleset_map, lint=lint)
    file_score = (
        display_score(result, scope.single_file, scope.scan_root, home=run.home().user_home)
        if scope.single_file is not None
        else None
    )
    return CheckRun(result, funnel_error, ruleset_map, mapper_error, file_score, scope)


def file_findings(run: CheckRun, file: Path, home: Path) -> tuple[FindingItem, ...]:
    """The findings a run reports for `file`; `home` is the home folder a `~/` path is relative to."""
    key = normalize_finding_path(str(file), run.scope.scan_root, home=home)
    return tuple(
        f for f in run.result.findings if normalize_finding_path(f.file, run.scope.scan_root, home=home) == key
    )


def check_path(
    path: str,
    project_root: Path,
    named: NamedPaths = NO_NAMED_PATHS,
    *,
    lint: LintService,
    run: RunContext,
    fetch: HttpGet,
    daemon: DaemonTransport,
    models: Models,
) -> CheckRun | Refusal:
    """Check `path` (directory or file): the `CheckRun`, or the `Refusal` saying why nothing was checked.

    A file `path` narrows the checked set to that single file. `named` is read as in `scope_for_path`. A
    missing file, a bad value or a runtime failure while checking is a `failed` refusal carrying its text.
    """
    try:
        scope = scope_for_path(path, project_root, named, run=run, fetch=fetch)
        if isinstance(scope, Refusal):
            return scope
        return check_scope(run, scope, lint, daemon, models)
    except (FileNotFoundError, ValueError, RuntimeError) as e:
        return Refusal("failed", str(e) or f"The check failed ({type(e).__name__}).")
