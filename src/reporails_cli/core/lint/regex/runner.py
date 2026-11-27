"""Regex execution engine + SARIF output."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path

import regex as re

from reporails_cli.core.discovery.walk import safe_resolve
from reporails_cli.core.lint.regex import matching
from reporails_cli.core.lint.regex.compiler import compile_rules
from reporails_cli.core.lint.regex.expect import (
    apply_min_lines_overrides,
    emit_expect_findings,
    file_matches_path_filter,
)
from reporails_cli.core.lint.regex.not_evaluated import PatternTimeoutError
from reporails_cli.core.mapper.imports import expand_imports_with_origins
from reporails_cli.core.platform.contract.json_value import JsonObject, as_int, as_list, as_object, as_str
from reporails_cli.core.platform.dto.lint import CheckKey, CompiledCheck, CompiledRuleSet
from reporails_cli.core.platform.dto.models import FileMatch, LocalFinding, Rule
from reporails_cli.core.platform.dto.ports import GitIgnored
from reporails_cli.core.platform.utils.file_read import read_file_head, read_file_text

logger = logging.getLogger(__name__)


_SNIPPET_MAX_LEN = 200


def _get_snippet(match: re.Match[str]) -> str:
    text: str = match.group(0)
    return text[:_SNIPPET_MAX_LEN] + "..." if len(text) > _SNIPPET_MAX_LEN else text


def _resolve_scan_targets(instruction_files: list[Path]) -> list[Path]:
    """The existing files of `instruction_files`, each once, in order."""
    seen: set[Path] = set()
    targets: list[Path] = []
    for ifile in instruction_files:
        resolved = safe_resolve(ifile)
        if resolved not in seen and resolved.exists():
            seen.add(resolved)
            targets.append(ifile)
    return targets


def _is_text_file(file_path: Path) -> bool:
    """Quick check if a file is likely text (not binary)."""
    try:
        return b"\x00" not in read_file_head(file_path, 8192)
    except OSError:
        return False


def _build_sarif(
    rule_results: list[JsonObject],
    rule_definitions: list[JsonObject],
    unfinished: list[tuple[CheckKey, str]] | None = None,
) -> JsonObject:
    """Build SARIF output dict matching downstream pipeline format.

    `unfinished` lists the `(check, file uri)` pairs whose search ran out of time; they
    ride under `notEvaluated`, each naming the rule the check ran under.
    """
    return {
        "notEvaluated": [
            {"ruleId": key.rule_id, "checkId": key.check_id, "uri": uri} for key, uri in dict.fromkeys(unfinished or ())
        ],
        "runs": [
            {
                "tool": {"driver": {"rules": [*rule_definitions]}},
                "results": [*rule_results],
            }
        ],
    }


def _partition_checks(
    checks: list[CompiledCheck],
) -> tuple[list[CompiledCheck], dict[str, list[CompiledCheck]]]:
    """Pre-partition checks into universal (no path filter) and path-filtered groups."""
    universal: list[CompiledCheck] = []
    by_pattern: dict[str, list[CompiledCheck]] = {}
    for check in checks:
        if not check.path_includes:
            universal.append(check)
        else:
            key = "|".join(check.path_includes)
            by_pattern.setdefault(key, []).append(check)
    return universal, by_pattern


def _get_applicable_checks(
    file_path: Path,
    scan_root: Path,
    universal: list[CompiledCheck],
    by_pattern: dict[str, list[CompiledCheck]],
) -> list[CompiledCheck]:
    """Get checks applicable to a file — universal + path-matched."""
    if not by_pattern:
        return universal

    try:
        rel_path = file_path.relative_to(scan_root).as_posix()
    except ValueError:
        rel_path = file_path.name

    applicable = list(universal)
    for checks in by_pattern.values():
        if file_matches_path_filter(rel_path, checks[0].path_includes):
            applicable.extend(checks)
    return applicable


def _relative_uri(path: Path, scan_root: Path) -> str:
    """`path` relative to the scan root as written in a result, or as it is when outside it."""
    for root in (scan_root, safe_resolve(scan_root)):
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            continue
    return path.as_posix()


def _emit_results(
    check: CompiledCheck,
    matches: list[re.Match[str]],
    file_uri: str,
    content: str,
    *,
    results: list[JsonObject],
    rule_defs: dict[str, JsonObject],
    imports: tuple[list[int], list[tuple[Path, int] | None], Path] | None = None,
) -> None:
    """Append SARIF results for matched check.

    `imports` is the line map and line origins of import-expanded `content` plus the scan root: a match
    is then reported on the file and line where its text is written.
    """
    if check.id not in rule_defs:
        rule_defs[check.id] = {
            "id": check.id,
            "defaultConfiguration": {"level": check.severity},
        }

    for match in matches:
        line = matching.find_line_number(content, match)
        uri = file_uri
        if imports:
            line_map, origins, scan_root = imports
            origin = origins[line - 1]
            if origin is None:
                line = line_map[line - 1]
            else:
                uri, line = _relative_uri(origin[0], scan_root), origin[1]
        snippet = _get_snippet(match)
        results.append(
            {
                "ruleId": check.id,
                "message": {"text": check.message},
                "properties": {"scannedUri": file_uri, "ruleId": check.rule_id},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {
                                "startLine": line,
                                "snippet": {"text": snippet},
                            },
                        }
                    }
                ],
            }
        )


_MAX_FILE_SIZE = 1_048_576  # 1 MB


def _check_hits(
    check: CompiledCheck,
    content: str,
    expanded: tuple[str, list[int], list[tuple[Path, int] | None]] | None,
    scan_root: Path,
) -> tuple[list[re.Match[str]], str, tuple[list[int], list[tuple[Path, int] | None], Path] | None]:
    """A check's matches, the text they were found in, and the import line mapping to report them against.

    A check that follows imports reads the import-expanded text; any other reads the file as written.
    """
    imports = None
    if check.follow_imports and expanded:
        content, imports = expanded[0], (expanded[1], expanded[2], scan_root)
    match_fn = matching.every_match_lines if check.every_match else matching.match_check
    return match_fn(check, content), content, imports


def _scan_file(
    file_path: Path,
    scan_root: Path,
    checks: list[CompiledCheck],
    results: list[JsonObject],
    rule_defs: dict[str, JsonObject],
    *,
    unfinished: list[tuple[CheckKey, str]],
    expand_user: Callable[[str], str],
) -> None:
    """Scan a single file against compiled checks, appending to results. `expand_user` writes out a `~` in an
    `@path` import.

    A check whose search runs out of time yields no matches and is added to `unfinished`
    as `(check, file uri)`.
    """
    try:
        if file_path.stat().st_size > _MAX_FILE_SIZE:
            logger.debug("Skipping oversized file: %s", file_path)
            return
        content = read_file_text(file_path, encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return

    try:
        file_uri = file_path.relative_to(scan_root).as_posix()
    except ValueError:
        file_uri = file_path.as_posix()

    follows_imports = any(c.follow_imports for c in checks)
    expanded = expand_imports_with_origins(content, file_path, scan_root, expand_user) if follows_imports else None
    for check in checks:
        try:
            matches, text, imports = _check_hits(check, content, expanded, scan_root)
        except PatternTimeoutError:
            unfinished.append((check.key, file_uri))
            continue
        if matches:
            _emit_results(
                check,
                matches,
                file_uri,
                text,
                results=results,
                rule_defs=rule_defs,
                imports=imports,
            )


def _scan_all_targets(
    scan_targets: list[Path],
    scan_root: Path,
    universal: list[CompiledCheck],
    by_pattern: dict[str, list[CompiledCheck]],
    expand_user: Callable[[str], str],
) -> JsonObject:
    """Scan all targets and return SARIF-shaped dict."""
    results: list[JsonObject] = []
    rule_defs: dict[str, JsonObject] = {}
    unfinished: list[tuple[CheckKey, str]] = []
    for file_path in scan_targets:
        if not file_path.is_file():
            continue
        individual = universal + _get_applicable_checks(file_path, scan_root, [], by_pattern)
        if not individual or not _is_text_file(file_path):
            continue
        _scan_file(file_path, scan_root, individual, results, rule_defs, unfinished=unfinished, expand_user=expand_user)
    return _build_sarif(results, list(rule_defs.values()), unfinished)


def scan_ruleset(
    ruleset: CompiledRuleSet,
    target: Path,
    instruction_files: list[Path],
    expand_user: Callable[[str], str],
) -> JsonObject:
    """Run a compiled ruleset over `instruction_files`, returns SARIF-shaped dict. `target` is the project folder;
    `expand_user` writes out a `~` in an `@path` import."""
    if not ruleset.checks:
        return {"runs": []}
    scan_targets = _resolve_scan_targets(instruction_files)
    if not scan_targets:
        return {"runs": []}
    universal, by_pattern = _partition_checks(ruleset.checks)
    return _scan_all_targets(scan_targets, target, universal, by_pattern, expand_user)


def _first_location(result: JsonObject) -> tuple[str, int, str]:
    """The file, line and matched text of a result's first location; `("", 0, "")` when it names none."""
    for loc in as_list(result.get("locations")):
        phys = as_object(as_object(loc).get("physicalLocation"))
        region = as_object(phys.get("region"))
        return (
            as_str(as_object(phys.get("artifactLocation")).get("uri")),
            as_int(region.get("startLine"), 0),
            as_str(as_object(region.get("snippet")).get("text")),
        )
    return "", 0, ""


def _collect_sarif_matches(
    sarif: JsonObject,
) -> tuple[
    set[tuple[CheckKey, str]],
    dict[tuple[CheckKey, str], list[tuple[int, str, str]]],
    dict[tuple[CheckKey, str], set[str]],
]:
    """Extract matched (check, file) pairs and details from SARIF output.

    A check is the rule it ran under together with its id: one check a rule carries from the rule it
    replaces runs under each such rule, and their results stay apart.

    Each detail carries a matched line, its message, and the matched text
    (SARIF ``region.snippet.text``). The matched text lets the merge layer
    recognize when two rules with the same pattern flagged one secret, so it
    reports once instead of twice. A pair holds one detail per matched line.

    The third value maps each `(check, scanned file)` to the files its matches are reported under: a
    match found through an import is reported under the imported file, yet it was found while scanning
    the importing one.
    """
    pairs: set[tuple[CheckKey, str]] = set()
    via: dict[tuple[CheckKey, str], set[str]] = {}
    details: dict[tuple[CheckKey, str], list[tuple[int, str, str]]] = {}
    for run in as_list(sarif.get("runs")):
        for raw in as_list(as_object(run).get("results")):
            result = as_object(raw)
            key = CheckKey(as_str(as_object(result.get("properties")).get("ruleId")), as_str(result.get("ruleId")))
            msg = as_str(as_object(result.get("message")).get("text"))
            fp, ln, snippet = _first_location(result)
            pairs.add((key, fp))
            scanned = as_str(as_object(result.get("properties")).get("scannedUri")) or fp
            via.setdefault((key, scanned), set()).add(fp)
            entry = (ln, msg, snippet)
            if entry not in details.setdefault((key, fp), []):
                details[(key, fp)].append(entry)
    return pairs, details, via


def _collect_not_evaluated(sarif: JsonObject) -> set[tuple[CheckKey, str]]:
    """The `(check, file)` pairs whose search ran out of time, from SARIF output."""
    entries = [as_object(e) for e in as_list(sarif.get("notEvaluated"))]
    return {(CheckKey(as_str(e.get("ruleId")), as_str(e.get("checkId"))), as_str(e.get("uri"))) for e in entries}


def _resolve_scanned_files(target: Path, instruction_files: list[Path]) -> list[str]:
    """The scanned files, relative to the project folder `target`."""
    scanned: list[str] = []
    for fp in _resolve_scan_targets(instruction_files):
        if not fp.is_file():
            continue
        try:
            scanned.append(fp.relative_to(target).as_posix())
        except ValueError:
            scanned.append(fp.as_posix())
    return scanned


def _committed_only(match: FileMatch | None) -> bool:
    """Whether a rule's `match` selects committed files and nothing else."""
    return match is not None and match.vcs in ("committed", ["committed"])


def _drop_ignored_sources(
    matched_pairs: set[tuple[CheckKey, str]],
    match_details: dict[tuple[CheckKey, str], list[tuple[int, str, str]]],
    committed_rules: frozenset[str],
    target: Path,
    git_ignored: GitIgnored | None,
) -> None:
    """Remove the matches of a committed-only rule found in a file git ignores.

    A check that follows imports reports an imported file's lines under that file, so the file the match
    is written in, not the file scanned, is the one git's verdict applies to.
    """
    if git_ignored is None:
        return
    held = [pair for pair in matched_pairs if pair[0].rule_id in committed_rules]
    sources = {pair[1]: target / pair[1] for pair in held}
    ignored = git_ignored(target, list(sources.values())) if sources else frozenset()
    for pair in held:
        if sources[pair[1]] in ignored:
            matched_pairs.discard(pair)
            match_details.pop(pair, None)


def _credit_importing_files(
    matched_pairs: set[tuple[CheckKey, str]],
    via: dict[tuple[CheckKey, str], set[str]],
    checks: list[CompiledCheck],
) -> None:
    """Mark a file as holding what an `expect: present` check found in a file it imports, once that match survives."""
    expects_present = {check.key for check in checks if not check.every_match}
    for (key, scanned), reported in via.items():
        if key in expects_present and any((key, fp) in matched_pairs for fp in reported):
            matched_pairs.add((key, scanned))


def run_checks(
    rules: list[Rule],
    target: Path,
    instruction_files: list[Path],
    *,
    min_lines_overrides: dict[str, int] | None = None,
    fix_by_rule: dict[str, str] | None = None,
    skill_entries: set[Path] | None = None,
    git_ignored: GitIgnored | None,
    expand_user: Callable[[str], str],
) -> list[LocalFinding]:
    """Execute regex validation of the rules' deterministic checks and return LocalFinding list.
    `expand_user` writes out a `~` in an `@path` import.

    `skill_entries` holds the resolved skill entry files of the run (None when it records no
    skills); an `entry_only` check reports on those alone.

    A rule whose `match` selects `vcs: committed` reports nothing found in a file `git_ignored` lists, an
    imported file included.

    `min_lines_overrides` maps full rule IDs (e.g. `CORE:S:0013`) to
    integer minimum line counts; values override defaults declared in the
    rule's `checks.yml`. Populated by callers from `.ails/config.yml`
    `rule_thresholds`.

    `fix_by_rule` maps full rule IDs to the canonical fix text declared
    in `rule.md` frontmatter. Populated by callers from the rule
    registry; propagates to `LocalFinding.fix` so MCP / JSON consumers
    can render the per-finding suggested edit.
    """
    ruleset = compile_rules(rules)
    checks = apply_min_lines_overrides(ruleset.checks, min_lines_overrides) if min_lines_overrides else ruleset.checks
    sarif = scan_ruleset(ruleset, target, instruction_files, expand_user)
    matched_pairs, match_details, via = _collect_sarif_matches(sarif)
    committed_rules = frozenset(rule.id for rule in rules if _committed_only(rule.match))
    _drop_ignored_sources(matched_pairs, match_details, committed_rules, target, git_ignored)
    _credit_importing_files(matched_pairs, via, checks)
    scanned_files = _resolve_scanned_files(target, instruction_files)
    return emit_expect_findings(
        checks,
        matched_pairs,
        match_details,
        scanned_files,
        scan_root=target,
        fix_by_rule=fix_by_rule,
        skill_entries=skill_entries,
        not_evaluated=_collect_not_evaluated(sarif),
    )
