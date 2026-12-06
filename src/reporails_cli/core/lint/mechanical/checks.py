"""Mechanical check implementations."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from reporails_cli.core.discovery.exclusions import leaves_out
from reporails_cli.core.discovery.file_aliases import dedupe_with_aliases
from reporails_cli.core.discovery.walk import inside_git_repository, path_glob, safe_resolve, walk_glob_matches
from reporails_cli.core.mapper.skills import skill_entry_paths
from reporails_cli.core.platform.contract.json_value import JsonValue, str_list
from reporails_cli.core.platform.contract.rule_pattern import compile_rule_pattern
from reporails_cli.core.platform.dto.checks import CheckResult
from reporails_cli.core.platform.dto.discovery import RunExclusions
from reporails_cli.core.platform.dto.models import ClassifiedFile, FileMatch
from reporails_cli.core.platform.policy.matching import file_matches
from reporails_cli.core.platform.utils.file_read import read_file_text
from reporails_cli.core.platform.utils.utils import read_frontmatter_file

if TYPE_CHECKING:
    from reporails_cli.core.platform.config.run_context import RunContext

# What a check reads: the check's own arguments (parsed `checks.yml` values), upstream annotations
# and the run's exclusions.
type CheckArgs = Mapping[str, JsonValue | RunExclusions]

# The argument that says the check belongs to a rule every agent shares (see `file_matches`).
AGNOSTIC_RULE_ARG = "_agnostic_rule"


def arg_value(args: CheckArgs, key: str, default: JsonValue = None) -> JsonValue:
    """The JSON value of argument `key`; `default` when it is absent, None when it holds the run's exclusions."""
    value = args.get(key, default)
    return None if isinstance(value, RunExclusions) else value


def arg_int(args: CheckArgs, key: str, default: int) -> int:
    """Argument `key` as an integer (`int()` of a number or numeric text); `default` when absent.

    Raises TypeError when the argument holds anything but a number or text.
    """
    value = arg_value(args, key, default)
    if isinstance(value, bool | int | float | str):
        return int(value)
    raise TypeError(f"check argument {key!r} is not a number: {value!r}")


def annotation_entries(args: CheckArgs) -> list[str]:
    """The text items of the first list argument (the annotation an upstream check handed in); empty when none."""
    for value in args.values():
        if isinstance(value, list):
            return str_list(value)
    return []


def match_type_arg(args: CheckArgs) -> str | list[str]:
    """The rule's match type handed in `args`: a type name, a list of them, or empty text when none was given."""
    value = arg_value(args, "_match_type", "")
    return str_list(value) if isinstance(value, list) else value if isinstance(value, str) else ""


def _safe_float(value: JsonValue, default: float = float("inf")) -> float:
    """Safely convert a value to float, returning default on failure."""
    if not isinstance(value, bool | int | float | str):
        return default
    try:
        return float(value)
    except ValueError:
        return default


def run_exclusions(args: CheckArgs) -> RunExclusions:
    """What the run leaves out: the set carried in `args["_exclusions"]`."""
    given = args.get("_exclusions")
    if not isinstance(given, RunExclusions):
        raise TypeError("a mechanical check runs without the run's exclusions")
    return given


def _resolve_glob_targets(pattern: str, root: Path, exclusions: RunExclusions) -> list[Path]:
    """Resolve a glob pattern relative to root: the regular files it matches, not entering
    any folder `exclusions` leaves out and dropping matches it leaves out.

    Hidden folders such as `.claude/` and `.cursor/` are walked, so `**/*.md`
    matches files under them. The intersection with `classified_files` in
    `get_target_files` bounds the result back to in-scope instruction files.
    """
    return [m for m in walk_glob_matches(root, pattern, exclusions) if not leaves_out(exclusions, m)]


def get_target_files(
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
    root: Path,
) -> list[Path]:
    """Get targets (see `_select_targets`); `entry_only` then keeps a skill's entry files."""
    targets = _select_targets(args, classified_files, root)
    if arg_value(args, "entry_only"):
        return _keep_skill_entries(targets, classified_files)
    return targets


def _keep_skill_entries(targets: list[Path], classified_files: list[ClassifiedFile]) -> list[Path]:
    """Keep the targets that are a skill's entry file; all of them when no classified file records a skill."""
    entries = skill_entry_paths(classified_files)
    if entries is None:
        return targets
    return [p for p in targets if safe_resolve(p) in entries]


def run_names(classified_files: list[ClassifiedFile], root: Path) -> dict[Path, Path]:
    """The name the run gives each classified file under `root`, by resolved path."""
    representatives, _ = dedupe_with_aliases((cf.path for cf in classified_files), root)
    return {safe_resolve(rep): rep for rep in representatives}


def _select_targets(
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
    root: Path,
) -> list[Path]:
    """Get target file paths: args.path ∩ classified > args._match_type > all classified files.

    Priority:
    1. Explicit glob pattern in args["path"] — resolved against root, then
       intersected with `classified_files` when that set is non-empty so
       a targeted `ails check <capability>:<name>` actually narrows the
       glob to in-scope files. Without the intersection, `path: "**/*.md"`
       would bypass capability narrowing and surface cross-file findings
       (e.g. broken links in `CLAUDE.md`) under unrelated focus targets.
    2. Match type from args["_match_type"] — filter classified files by type
    3. Fallback: all classified file paths
    """
    path_pattern = arg_value(args, "path", "")
    if path_pattern:
        glob_targets = _resolve_glob_targets(str(path_pattern), root, run_exclusions(args))
        if not classified_files:
            return glob_targets
        # One entry per resolved file, under the name the run gives that file everywhere else:
        # a symlink or second name never adds its own.
        by_resolved = run_names(classified_files, root)
        narrowed: dict[Path, Path] = {}
        for p in glob_targets:
            resolved = safe_resolve(p)
            if resolved in by_resolved:
                narrowed.setdefault(resolved, by_resolved[resolved])
        return list(narrowed.values())

    match_type = match_type_arg(args)
    if match_type and classified_files:
        # `match.type` may be a list (`{type: [config, hooks]}`) — compare through
        # the shared matching predicate, never `==`, or a list-valued type matches
        # nothing and the check reports "No matching files found" on a file it owns.
        by_type = FileMatch(type=match_type)
        agnostic = arg_value(args, AGNOSTIC_RULE_ARG, False) is True
        matched = [cf.path for cf in classified_files if file_matches(cf, by_type, agnostic=agnostic)]
        if matched:
            return matched
        # No files of this type — return empty, don't fall back to all files.
        # A config rule shouldn't check memory files just because no config exists.
        return []

    if classified_files:
        return [cf.path for cf in classified_files]

    return []


def target_texts(
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
    root: Path,
) -> Iterator[tuple[Path, str]]:
    """Yield each target file with its text; files that are not regular files or cannot be read are skipped."""
    for match in get_target_files(args, classified_files, root):
        if not match.is_file():
            continue
        try:
            yield match, read_file_text(match, errors="replace")
        except OSError:
            continue


def _get_counted_files(
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
    root: Path,
) -> set[Path]:
    """Get files for counting/sizing checks: args.pattern > classified files."""
    raw_pattern = str(arg_value(args, "pattern", ""))
    if raw_pattern:
        all_files: set[Path] = set()
        all_files.update(m for m in _resolve_glob_targets(raw_pattern, root, run_exclusions(args)) if m.is_file())
        return all_files

    if classified_files:
        return {cf.path for cf in classified_files if cf.path.is_file()}

    # No classified files — return empty instead of globbing entire project tree
    return set()


def file_exists(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that at least one file matching the target pattern exists."""
    files = get_target_files(args, classified_files, root)
    if any(f.exists() for f in files):
        return CheckResult(passed=True, message="File found")
    return CheckResult(passed=False, message="No matching files found")


def directory_exists(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    _classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that a directory exists."""
    path = str(arg_value(args, "path", ""))
    if (root / path).is_dir():
        return CheckResult(passed=True, message=f"Directory exists: {path}")
    return CheckResult(passed=False, message=f"Directory not found: {path}")


def directory_contains(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    _classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that a directory contains at least min_count files."""
    path = str(arg_value(args, "path", ""))
    pattern = str(arg_value(args, "pattern", "*"))
    min_count = arg_int(args, "min", 1)
    target = root / path
    if not target.is_dir():
        return CheckResult(passed=False, message=f"Directory not found: {path}")
    matches = path_glob(target, pattern)
    if len(matches) >= min_count:
        return CheckResult(passed=True, message=f"Found {len(matches)} file(s)")
    return CheckResult(passed=False, message=f"Found {len(matches)}, need {min_count}")


def git_tracked(
    _run: RunContext,
    root: Path,
    _args: CheckArgs,
    _classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that the project is git-tracked.

    A folder inside a git repository counts as tracked. In test fixtures,
    .git_marker stands in for .git (git cannot track .git paths).
    """
    if (root / ".git_marker").exists() or inside_git_repository(root):
        return CheckResult(passed=True, message="Git repository detected")
    return CheckResult(passed=False, message="Not a git repository")


def _is_set(value: JsonValue) -> bool:
    """A frontmatter value that says something: not absent, null or blank text."""
    return value is not None and (not isinstance(value, str) or bool(value.strip()))


def _value_gap(value: JsonValue, args: CheckArgs, key: str) -> str | None:
    """Why the parsed `value` of `key` breaks `max_length` or `value_pattern_absent`; None when it holds.

    The value is measured as parsed: a folded block counts its folded text, and a trailing comment
    and the line ending are not part of it.
    """
    if value is None:
        return None
    text = value.strip() if isinstance(value, str) else str(value)
    max_length = arg_value(args, "max_length")
    if max_length is not None and len(text) > arg_int(args, "max_length", 0):
        return f"Frontmatter key '{key}' is {len(text)} characters, over {max_length}"
    forbidden = str(arg_value(args, "value_pattern_absent", ""))
    if forbidden and compile_rule_pattern(forbidden).search(text):
        return f"Frontmatter key '{key}' value matches forbidden pattern {forbidden}"
    return None


def _is_bounded(args: CheckArgs) -> bool:
    """Whether the check bounds a present value (`max_length`, `value_pattern_absent`) instead of requiring a key."""
    return arg_value(args, "max_length") is not None or bool(arg_value(args, "value_pattern_absent"))


def _frontmatter_key_gap(path: Path, keys: list[str], args: CheckArgs, label: str) -> str | None:
    """Why `path` lacks every one of `keys` in its frontmatter block; None when one is defined.

    When the check is bounded, an absent key is not a gap and a present one is a gap when its
    parsed value breaks a bound.
    A block that does not read as YAML is not a gap: `frontmatter_valid_yaml` reports it.
    """
    read = read_frontmatter_file(path, lenient=bool(arg_value(args, "lenient", False)))
    if read is not None and read.problem is not None:
        return None
    if _is_bounded(args):
        if read is None or read.data is None:
            return None
        return next((g for k in keys if (g := _value_gap(read.data.get(k), args, k))), None)
    if read is not None and read.data is not None and any(_is_set(read.data.get(k)) for k in keys):
        return None
    return f"Frontmatter key {label} not found"


def frontmatter_key(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that every target file has a specific YAML frontmatter key.

    Each file missing every listed key is its own occurrence, so one
    compliant sibling in a multi-file match set (e.g. a second Copilot
    `*.instructions.md`) does not hide another file's missing key.

    `max_length` (characters) and `value_pattern_absent` (a regex) instead bound the parsed value
    of a key that is present; a file without the key passes.
    """
    key = str(arg_value(args, "key", ""))
    alt_key = str(arg_value(args, "alt_key", ""))
    keys = [key] + ([alt_key] if alt_key else [])
    label = " or ".join(f"'{k}'" for k in keys)
    targets = [m for m in get_target_files(args, classified_files, root) if m.is_file()]
    if not targets:
        return CheckResult(passed=_is_bounded(args), message=f"Frontmatter key {label} not found")

    missing: list[tuple[str, str]] = []
    for match in targets:
        gap = _frontmatter_key_gap(match, keys, args, label)
        if gap is not None:
            rel = match.relative_to(root).as_posix() if match.is_relative_to(root) else match.name
            missing.append((f"{rel}:0", gap))

    if missing:
        return CheckResult(
            passed=False,
            message=f"{len(missing)} file(s) missing frontmatter key {label}",
            occurrences=missing,
        )
    return CheckResult(passed=True, message=f"Key {label} found in all target file(s)")


def file_count(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that file count is within bounds."""
    min_count = arg_int(args, "min", 0)
    max_count = _safe_float(arg_value(args, "max"), float("inf"))
    all_files = _get_counted_files(args, classified_files, root)
    count = len(all_files)
    if min_count <= count <= max_count:
        return CheckResult(passed=True, message=f"File count {count} within bounds")
    return CheckResult(passed=False, message=f"File count {count} outside bounds")


def line_count(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that file line count is within bounds."""
    max_lines = _safe_float(arg_value(args, "max"), float("inf"))
    min_lines = arg_int(args, "min", 0)
    for match in get_target_files(args, classified_files, root):
        if not match.is_file():
            continue
        try:
            rel = match.relative_to(root).as_posix() if match.is_relative_to(root) else match.name
            count = len(read_file_text(match, errors="replace").splitlines())
            if count > max_lines:
                return CheckResult(
                    passed=False,
                    message=f"{match.name}: {count} lines exceeds max {max_lines}",
                    location=f"{rel}:0",
                )
            if count < min_lines:
                return CheckResult(
                    passed=False,
                    message=f"{match.name}: {count} lines below min {min_lines}",
                    location=f"{rel}:0",
                )
        except OSError as e:
            return CheckResult(passed=False, message=f"Error reading {match.name}: {e}")
    return CheckResult(passed=True, message="Line counts within bounds")


def byte_size(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that file size is within bounds."""
    max_bytes = _safe_float(arg_value(args, "max"), float("inf"))
    min_bytes = int(_safe_float(arg_value(args, "min", 0), 0))
    for match in get_target_files(args, classified_files, root):
        if not match.is_file():
            continue
        rel = match.relative_to(root).as_posix() if match.is_relative_to(root) else match.name
        size = match.stat().st_size
        if size > max_bytes:
            return CheckResult(passed=False, message=f"{match.name}: {size}B exceeds max", location=f"{rel}:0")
        if size < min_bytes:
            return CheckResult(passed=False, message=f"{match.name}: {size}B below min", location=f"{rel}:0")
    return CheckResult(passed=True, message="File sizes within bounds")
