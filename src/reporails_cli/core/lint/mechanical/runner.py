"""Mechanical check runner — dispatches rule checks to Python functions.

Produces Violation objects compatible with the scoring pipeline.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

from reporails_cli.core.discovery.walk import is_under, shared_dir_listings
from reporails_cli.core.lint.mechanical.checks import AGNOSTIC_RULE_ARG, get_target_files
from reporails_cli.core.lint.mechanical.registry import MECHANICAL_CHECKS
from reporails_cli.core.lint.regex.compiler import checks_run
from reporails_cli.core.platform.contract.json_value import JsonValue
from reporails_cli.core.platform.dto.checks import CheckResult
from reporails_cli.core.platform.dto.discovery import RunExclusions
from reporails_cli.core.platform.dto.lint import parent_rule_id
from reporails_cli.core.platform.dto.models import Check, ClassifiedFile, FileMatch, Rule, Violation
from reporails_cli.core.platform.policy.matching import MAIN_TYPE_NAME, file_matches, match_files
from reporails_cli.core.platform.utils.utils import outside_home_key

if TYPE_CHECKING:
    from reporails_cli.core.platform.config.run_context import RunContext
    from reporails_cli.core.platform.dto.run import PathAnchors

logger = logging.getLogger(__name__)


class UnknownCheckError(LookupError):
    """A check name that no mechanical check is registered under."""


def run_mechanical_check(
    run: RunContext,
    check: Check,
    root: Path,
    classified_files: list[ClassifiedFile],
    *,
    extra_args: Mapping[str, JsonValue] | None = None,
    match_type: str | list[str] | None = None,
    agnostic: bool = False,
    exclusions: RunExclusions,
) -> CheckResult | None:
    """Run one mechanical check.

    `extra_args` (upstream annotations) sit under the check's own `args`, so a check.yml entry
    always wins. `match_type` is the rule's match type and `agnostic` whether the rule is
    shared by every agent; the check scopes to the rule's file targets unless `_targets` is given.
    `exclusions` is what the run leaves out; the check resolves its file targets under it.

    Returns None when the check is `entry_only` and no skill entry file is in scope (nothing to
    judge). Raises `UnknownCheckError` for a check name that is not registered; any exception
    the check itself raises propagates unchanged.
    """
    fn = MECHANICAL_CHECKS.get(check.check or "")
    if fn is None:
        raise UnknownCheckError(check.check)
    args: dict[str, JsonValue | RunExclusions] = {}
    if extra_args:
        args.update(extra_args)
    args.update(check.args or {})
    if match_type and "_targets" not in args:
        args["_match_type"] = [*match_type] if isinstance(match_type, list) else match_type
        args[AGNOSTIC_RULE_ARG] = agnostic
    args["_exclusions"] = exclusions
    if args.get("entry_only") and not get_target_files(args, classified_files, root):
        return None
    result: CheckResult = fn(run, root, args, classified_files)
    return result


def dispatch_single_check(
    run: RunContext,
    check: Check,
    rule: Rule,
    root: Path,
    classified_files: list[ClassifiedFile],
    *,
    location: str,
    extra_args: Mapping[str, JsonValue] | None = None,
    exclusions: RunExclusions,
) -> tuple[Violation | None, CheckResult | None]:
    """Dispatch a single mechanical check and return (violation, raw_result).

    Args:
        run: The run the check reads its folders and settings from.
        check: Check definition (must have type="mechanical" and check name).
        rule: Parent rule for context (id, title).
        root: Project root directory.
        classified_files: Classified files for file targeting.
        location: Pre-resolved location string for violation reporting.
        extra_args: Annotations accumulated from prior mechanical checks in
            the same rule's chain (`discovered_imports`, `discovered_markdown_links`,
            etc.). Merged into `args` below the check's own declared args, so a
            check.yml `args:` entry always wins over an upstream annotation.
        exclusions: What the run leaves out, handed to the check.

    Returns:
        Tuple of (Violation if check failed else None, raw CheckResult or None on error).
    """
    if not check.check:
        return None, None

    match_type = rule.match.type if rule.match is not None else None
    try:
        result = run_mechanical_check(
            run,
            check,
            root,
            classified_files,
            extra_args=extra_args,
            match_type=match_type,
            agnostic=rule.agent_agnostic,
            exclusions=exclusions,
        )
    except UnknownCheckError:
        logger.warning("Unknown mechanical check: %s (rule %s)", check.check, rule.id)
        return None, None
    except Exception:  # pylint: disable=broad-exception-caught  # a failing check is logged and skipped so the run keeps serving the other rules
        logger.exception("Mechanical check %s failed for rule %s", check.check, rule.id)
        return None, None
    if result is None:
        return None, None

    passed = result.passed if check.expect == "present" else not result.passed
    if not passed:
        # Check-level severity/message override rule-level defaults
        sev = check.severity or rule.severity
        msg = check.message or result.message
        violation = Violation(
            rule_id=rule.id,
            rule_title=rule.title,
            location=result.location or location,
            message=msg,
            severity=sev,
            check_id=check.id,
            fix=rule.fix,
        )
        return violation, result

    return None, result


def run_mechanical_checks(
    run: RunContext,
    rules: dict[str, Rule],
    target: Path,
    classified_files: list[ClassifiedFile],
    *,
    scoped: bool = False,
    project_checks: str = "all",
    exclusions: RunExclusions,
) -> list[Violation]:
    """Run mechanical checks from rules and return violations.

    Scans each rule's checks array for entries with `type="mechanical"`.
    Rules of any type (mechanical, deterministic, semantic) may contain
    mechanical checks — the runner filters by check.type internally.

    Args:
        run: The run; a user-scope file's location is shown `~/`-relative to its home folder.
        rules: Dict of applicable rules (any rule type accepted)
        target: Project root directory
        classified_files: Classified files for file targeting
        scoped: When True, skip project-aggregate checks that are
            meaningless on a narrowed subset (checks with `project_scope: aggregate`).
            Checks with `project_scope: once` still run.
        project_checks: ``"all"`` runs every check; ``"defer"`` skips the project-wide
            checks of core rules (a later whole-project pass runs them once);
            ``"only"`` runs nothing but the project-wide checks.
        exclusions: What the run leaves out; checks resolve their file targets under it.

    Returns:
        List of Violation objects for failed checks
    """
    with shared_dir_listings():
        return _run_mechanical_checks(
            run,
            rules,
            target,
            classified_files,
            scoped=scoped,
            project_checks=project_checks,
            exclusions=exclusions,
        )


def _run_mechanical_checks(
    run: RunContext,
    rules: dict[str, Rule],
    target: Path,
    classified_files: list[ClassifiedFile],
    *,
    scoped: bool,
    project_checks: str,
    exclusions: RunExclusions,
) -> list[Violation]:
    """The check loop of `run_mechanical_checks`, run inside its shared directory listings."""
    violations: list[Violation] = []
    anchors = run.home().anchors(target)

    for rule in rules.values():
        # Filter classified files by rule match criteria (type, scope, format, etc.)
        if rule.match:
            matched = match_files(classified_files, rule.match, agnostic=rule.agent_agnostic)
            if not matched:
                continue
        else:
            matched = classified_files

        # Annotations accumulated across mechanical checks in this rule's chain.
        # `extract_imports` writes `discovered_imports` into its CheckResult;
        # `check_import_targets_exist` later in the same rule reads it via
        # the extra_args injection in `dispatch_single_check`.
        accumulated_args: dict[str, JsonValue] = {}
        for check in checks_run(rule.id, rule.checks, parent_rule_id(rule)):
            if check.type != "mechanical":
                continue
            if scoped and check.project_scope == "aggregate":
                continue
            if project_checks == "only" and not check.project_scope:
                continue
            if project_checks == "defer" and check.project_scope and rule.agent_agnostic:
                continue
            violation, result = dispatch_single_check(
                run,
                check,
                rule,
                target,
                matched,
                location=resolve_location(anchors, rule.match, matched, agnostic=rule.agent_agnostic),
                extra_args=accumulated_args,
                exclusions=exclusions,
            )
            if violation and result is not None and result.occurrences:
                violations.extend(replace(violation, location=loc, message=msg) for loc, msg in result.occurrences)
            elif violation:
                violations.append(violation)
            if result is not None and result.annotations:
                accumulated_args.update(result.annotations)

    return violations


def _classified_display(cf: ClassifiedFile, anchors: PathAnchors) -> str:
    """Render a classified file's path for display.

    Project-scope files render relative to the project root of `anchors`. Files the classifier
    marked `precedence: user` (per the matching pattern in
    `framework/rules/<agent>/config.yml`) render with a `~/` prefix when
    rooted under the home folder. Everything else falls back to basename.
    """
    try:
        return cf.path.relative_to(anchors.root).as_posix()
    except ValueError:
        pass
    if cf.properties.get("precedence") == "user" and cf.path.is_absolute():
        under_home = outside_home_key(cf.path, anchors)
        if under_home is not None:
            return under_home
    return cf.path.name


def _first_classified_path(
    classified_files: list[ClassifiedFile],
    anchors: PathAnchors,
    *type_names: str,
    agnostic: bool,
) -> str | None:
    """Return first relative path from classified files matching any type name (see `file_matches`).

    Only return project-scope files (under the root of `anchors`). User-scope and
    managed-scope files are not viable attribution points for project-wide
    findings — attributing `Total instruction size exceeds limit` to
    `~/.claude/CLAUDE.md` is misleading when the project itself has no
    project-scope main file.
    """
    for type_name in type_names:
        by_type = FileMatch(type=type_name)
        for cf in classified_files:
            if not file_matches(cf, by_type, agnostic=agnostic):
                continue
            if _is_under_root(cf.path, anchors.root):
                return _classified_display(cf, anchors)
    return None


def _is_under_root(path: Path, root: Path) -> bool:
    """True when `path` resolves to a location under `root`."""
    return is_under(path, root)


def resolve_location(
    anchors: PathAnchors,
    match: FileMatch | None,
    classified_files: list[ClassifiedFile],
    *,
    agnostic: bool,
) -> str:
    """Resolve a location string for mechanical violations.

    Uses the rule's `match` to determine the best file for violation attribution.
    For rules matching 'main' type or match-all ({}), prefers the main file.

    Args:
        anchors: The project root and home spellings a path is shown relative to
        match: The rule's file match
        classified_files: Classified files for path lookup
        agnostic: Whether the rule is shared by every agent (see `file_matches`)

    Returns:
        Location string (e.g., "CLAUDE.md:0" or ".:0")
    """
    path = _resolve_location_path(match, classified_files, anchors, agnostic)
    return f"{path}:0" if path else ".:0"


def _resolve_location_path(
    match: FileMatch | None,
    classified_files: list[ClassifiedFile],
    anchors: PathAnchors,
    agnostic: bool,
) -> str | None:
    """Find the best file path for violation attribution. Returns None for project root."""
    if match is None:
        return None

    # For typed matches, find a file of that type
    if match.type:
        type_names = match.type if isinstance(match.type, list) else [match.type]
        return _first_classified_path(classified_files, anchors, *type_names, agnostic=agnostic)

    # Wildcard match (type is None) — prefer main file, then any project-scope file
    path = _first_classified_path(classified_files, anchors, MAIN_TYPE_NAME, agnostic=agnostic)
    return path or _first_project_scope_path(classified_files, anchors)


def _first_project_scope_path(classified_files: list[ClassifiedFile], anchors: PathAnchors) -> str | None:
    """Display path of the first project-scope file (under the root of `anchors`); None when there is none.

    Skips user-scope and managed-scope files so project-wide rules don't misattribute
    findings to `~/.claude/CLAUDE.md` when the project has no project-scope main.
    """
    for cf in classified_files:
        if _is_under_root(cf.path, anchors.root):
            return _classified_display(cf, anchors)
    return None
