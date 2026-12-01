"""Advanced mechanical checks — content reading, import following, aggregation.

These checks are more complex than the simple structural checks in checks.py.
They are registered in MECHANICAL_CHECKS by registry.py.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from reporails_cli.core.discovery.exclusions import leaves_out, no_exclusions
from reporails_cli.core.discovery.walk import entries, safe_resolve, walk_files, walk_glob_matches
from reporails_cli.core.lint.mechanical.checks import (
    CheckArgs,
    _get_counted_files,
    _safe_float,
    annotation_entries,
    arg_int,
    arg_value,
    get_target_files,
    run_exclusions,
    run_names,
    target_texts,
)
from reporails_cli.core.mapper.imports import MARKDOWN_RULE_SUFFIXES, import_refs, import_refs_with_lines
from reporails_cli.core.mapper.inspect import path_filter_key, split_top_level_commas
from reporails_cli.core.mapper.parse import parse_blocks
from reporails_cli.core.mapper.skills import one_level_skills_roots, slot_subfolders
from reporails_cli.core.platform.contract.json_value import JsonValue, as_list, str_list
from reporails_cli.core.platform.dto.checks import CheckResult
from reporails_cli.core.platform.dto.discovery import RunExclusions
from reporails_cli.core.platform.dto.frontmatter import FrontmatterBlock
from reporails_cli.core.platform.dto.models import ClassifiedFile
from reporails_cli.core.platform.utils.file_read import read_file_text
from reporails_cli.core.platform.utils.utils import read_frontmatter, read_frontmatter_file

if TYPE_CHECKING:
    from reporails_cli.core.platform.config.run_context import RunContext


def frontmatter_present(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that every target file has a YAML frontmatter block.

    Each file with no frontmatter block is its own occurrence, so one
    compliant sibling in a multi-file match set does not hide another
    file's missing block.
    """
    targets = [m for m in get_target_files(args, classified_files, root) if m.is_file()]
    if not targets:
        return CheckResult(passed=False, message="No frontmatter block found")

    missing: list[tuple[str, str]] = []
    for match in targets:
        read = read_frontmatter_file(match, lenient=bool(arg_value(args, "lenient", False)))
        if read is None or read.block is None:
            rel = match.relative_to(root).as_posix() if match.is_relative_to(root) else match.name
            missing.append((f"{rel}:0", "No frontmatter block found"))

    if missing:
        return CheckResult(
            passed=False,
            message=f"{len(missing)} file(s) missing a frontmatter block",
            occurrences=missing,
        )
    return CheckResult(passed=True, message="Frontmatter block found in all target file(s)")


def frontmatter_matches_dirname(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check a frontmatter field equals its file's containing directory name.

    Generic over the field (`args['field']`, default `name`) and the target
    file set, so any rule asserting "frontmatter <field> == directory" reuses
    it. Two inputs per file: the field value read through the YAML parser (so a
    quoted scalar such as `"foo-bar"` compares as the bare string `foo-bar`)
    and the parent directory name. A present value that differs from the
    directory is the violation — a bare presence-regex cannot express it. An
    absent value is not a violation: a loader that defaults the field to the
    directory name trivially matches.

    Operates on the classified target files so an external single-file target
    resolves correctly, unlike a project-root glob.
    """
    field = str(arg_value(args, "field", "name"))
    for target in get_target_files(args, classified_files, root):
        if not target.is_file():
            continue
        directory = target.parent.name
        read = read_frontmatter_file(target, lenient=bool(arg_value(args, "lenient", False)))
        fm = read.data if read is not None else None
        raw = fm.get(field) if fm is not None else None
        if not isinstance(raw, str):
            continue
        value = raw.strip()
        if value != directory:
            rel = target.relative_to(root).as_posix() if target.is_relative_to(root) else target.name
            return CheckResult(
                passed=False,
                message=f"Frontmatter {field} '{value}' does not match directory '{directory}'",
                location=f"{rel}:1",
            )
    return CheckResult(passed=True, message=f"Frontmatter {field} matches directory")


def frontmatter_valid_yaml(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that every target file's frontmatter block reads as a YAML mapping.

    Each file whose block does not is its own occurrence, at the line of the problem; a file
    with no block passes (a missing block is the presence check's finding). With `args.lenient`
    a block that reads once its one-line values are quoted passes, as a path filter is read.
    """
    broken: list[tuple[str, str]] = []
    for match in get_target_files(args, classified_files, root):
        lenient = bool(arg_value(args, "lenient", False))
        read = read_frontmatter_file(match, lenient=lenient) if match.is_file() else None
        if read is not None and read.problem is not None:
            rel = match.relative_to(root).as_posix() if match.is_relative_to(root) else match.name
            broken.append((f"{rel}:{read.problem.line}", f"Frontmatter is not valid YAML: {read.problem.message}"))
    if broken:
        return CheckResult(
            passed=False,
            message=f"{len(broken)} file(s) with frontmatter that is not valid YAML",
            occurrences=broken,
        )
    return CheckResult(passed=True, message="All frontmatter blocks read as YAML")


# A paragraph line that opens with hashes and no space after them: the heading it was meant to be,
# which the parse reads as running text.
_BROKEN_HEADING_RE = re.compile(r"#{1,6}[^ #]")


def _broken_heading_line(content: str) -> int | None:
    """File line of the first paragraph line that looks like a heading missing its space after `#`.

    Only running text is read: a `#!/bin/bash` or `# comment` line in a fenced block, an indented
    code block or the frontmatter is not a heading and is not looked at.
    """
    tokens, offset = parse_blocks(content)
    for i, tok in enumerate(tokens):
        if tok.type != "inline" or tokens[i - 1].type != "paragraph_open" or tokens[i - 1].level or tok.map is None:
            continue
        for n, line in enumerate(tok.content.split("\n")):
            if _BROKEN_HEADING_RE.match(line):
                return int(tok.map[0]) + offset + n + 1
    return None


def valid_markdown(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check for structural markdown issues in target files."""
    for match, content in target_texts(args, classified_files, root):
        line_num = _broken_heading_line(content)
        if line_num is not None:
            rel = match.relative_to(root).as_posix() if match.is_relative_to(root) else match.name
            return CheckResult(
                passed=False,
                message=f"Broken heading (missing space after #) in {match.name}",
                location=f"{rel}:{line_num}",
            )
    return CheckResult(passed=True, message="Markdown structure valid")


def path_resolves(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that target paths exist."""
    files = get_target_files(args, classified_files, root)
    if files:
        return CheckResult(passed=True, message="Target paths exist")
    return CheckResult(passed=False, message="No matching paths found")


def extract_imports(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check for @import references in instruction files.

    Reads the imports through `import_refs_with_lines` in `core/mapper/imports.py` so detection
    matches `expand_imports` — a reference inside code (a fenced or indented block, or
    a span such as `` `npx @reporails/cli check .` ``, documenting a scoped npm
    package), an email and a non-path `@token` are not imports.

    Annotates `discovered_imports` as a list of `"<file-rel>::<ref>::<line>"` entries, so each
    reference stays with the file that holds it; `<file-rel>` is the file's path relative to
    the root, or its full path when it sits outside the root.
    """
    imports_found: list[str] = []
    for match in get_target_files(args, classified_files, root):
        if not match.is_file():
            continue
        rel = match.relative_to(root).as_posix() if match.is_relative_to(root) else str(match)
        try:
            refs = import_refs_with_lines(read_file_text(match, errors="replace"))
        except OSError:
            continue
        imports_found.extend(f"{rel}::{ref}::{line}" for ref, line in refs)
    if imports_found:
        return CheckResult(
            passed=True,
            message=f"Found {len(imports_found)} import(s)",
            annotations={"discovered_imports": [*imports_found]},
        )
    # No imports is valid — nothing to validate. Pass with empty annotations
    # so check_import_targets_exist sees no work and also passes.
    return CheckResult(passed=True, message="No imports found")


# Loading modes that do NOT contribute to the always-injected ("one round")
# footprint: on_demand / discoverable surfaces load only when recalled or read.
_EXCLUDED_LOADING = frozenset({"on_demand", "discoverable"})
# Progressive-disclosure surfaces (skills, agents) inject only their
# name + description metadata at startup, not their body.
_PROGRESSIVE_LOADING = frozenset({"on_invocation"})


def _metadata_bytes(path: Path) -> int:
    """Startup footprint of a progressive surface — its name + description frontmatter only."""
    try:
        content = read_file_text(path, errors="replace")
    except OSError:
        return 0
    fm = read_frontmatter(content).data
    if fm is None:
        return 0
    return len(f"{fm.get('name', '')}{fm.get('description', '')}".encode())


def _eager_bytes(cf: ClassifiedFile) -> int:
    """Bytes a classified surface contributes to the one-round (always-injected) footprint."""
    loading = cf.properties.get("loading")
    if loading in _EXCLUDED_LOADING:
        return 0
    try:
        if loading in _PROGRESSIVE_LOADING:
            return _metadata_bytes(cf.path)
        return cf.path.stat().st_size
    except OSError:
        return 0


def aggregate_byte_size(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check the always-injected ("one round") instruction footprint against a byte cap.

    Counts only what an agent loads every round: eager files (`loading: session_start`)
    in full; progressive-disclosure surfaces (skills, agents — `loading: on_invocation`)
    by their name + description metadata only; recalled/conditional surfaces
    (`loading: on_demand` / `discoverable`, incl. recalled memory siblings) not at all.
    The `pattern` form keeps counting full file sizes (no classified metadata).
    """
    max_bytes = _safe_float(arg_value(args, "max"), float("inf"))
    if arg_value(args, "pattern"):
        total = sum(f.stat().st_size for f in _get_counted_files(args, classified_files, root))
    else:
        total = sum(_eager_bytes(cf) for cf in classified_files if cf.path.is_file())
    if total <= max_bytes:
        return CheckResult(passed=True, message=f"Total {total}B within limit")
    return CheckResult(passed=False, message=f"Total {total}B exceeds max {max_bytes}")


def import_depth(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that @import chains do not exceed max depth."""
    max_depth_val = arg_int(args, "max", 5)

    def follow(filepath: Path, visited: set[Path], depth: int) -> int:
        if filepath in visited or not filepath.is_file():
            return depth
        visited.add(filepath)
        try:
            content = read_file_text(filepath, errors="replace")
        except OSError:
            return depth
        max_d = depth
        for ref in import_refs(content):
            target = filepath.parent / ref
            if target.is_file():
                max_d = max(max_d, follow(target, visited, depth + 1))
        return max_d

    for match in get_target_files(args, classified_files, root):
        if not match.is_file():
            continue
        deepest = follow(match, set(), 0)
        if deepest > max_depth_val:
            return CheckResult(
                passed=False,
                message=f"{match.name}: depth {deepest} exceeds max {max_depth_val}",
            )
    return CheckResult(passed=True, message=f"Import depth within limit ({max_depth_val})")


def directory_file_types(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    _classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that all files in a directory match allowed extensions."""
    path = str(arg_value(args, "path", ""))
    extensions = str_list(arg_value(args, "extensions", []))
    target = root / path
    if not target.is_dir():
        return CheckResult(passed=True, message=f"Directory not found: {path} (OK)")
    bad = [f.name for f in entries(target) if f.is_file() and f.suffix not in extensions]
    if bad:
        return CheckResult(passed=False, message=f"Non-{extensions} files: {', '.join(bad[:5])}")
    return CheckResult(passed=True, message=f"All files in {path} match {extensions}")


def skill_entrypoint_present(
    run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Flag skill directories that lack a SKILL.md entry point.

    Skills roots come from the run's skill entry patterns (the folders that hold the
    recorded skills), never from where a `SKILL.md` happens to sit; every immediate
    subdirectory of such a root must contain the entry file. A root whose pattern lets a
    skill sit deeper (a category folder) is not checked. Project-aggregate: enumerates whole
    skills roots, so its check entry is marked `project_scope: aggregate` to skip under scoped runs.
    """
    entry = str(arg_value(args, "entry", "SKILL.md"))
    roots = one_level_skills_roots(classified_files, root, run)
    missing: list[str] = []
    exclusions = run_exclusions(args)
    for skills_root in sorted(roots):
        for sub in slot_subfolders(skills_root):
            if not (sub / entry).is_file() and not leaves_out(exclusions, sub):
                rel = sub.relative_to(root).as_posix() if sub.is_relative_to(root) else sub.name
                missing.append(rel)
    if not missing:
        return CheckResult(passed=True, message=f"All skill directories contain {entry}")
    return CheckResult(
        passed=False,
        message=f"Skill directory missing {entry}: {', '.join(missing[:5])}",
        location=f"{missing[0]}:0",
    )


def _rule_file_subjects(
    target: Path, root: Path, exclusions: RunExclusions, classified_files: list[ClassifiedFile]
) -> tuple[list[Path], dict[Path, Path]]:
    """The markdown rule files under `target` the run does not leave out and, when the run classified files, the
    names it gave them; only the classified ones remain then."""
    subjects = [
        f
        for f in walk_files(target, exclusions, lambda f: f.suffix in MARKDOWN_RULE_SUFFIXES)
        if not leaves_out(exclusions, f)
    ]
    if not classified_files:
        return subjects, {}
    names = run_names(classified_files, root)
    return [f for f in subjects if safe_resolve(f) in names], names


def frontmatter_valid_glob(
    run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that YAML frontmatter path entries use valid glob syntax.

    When require_matches is true, also checks that each glob pattern
    matches at least one file in the project root. Walks the target
    directory recursively so nested rule files (e.g. a subfolder under
    `.cursor/rules/`) are covered, and accepts `.mdc` alongside `.md` —
    Cursor's own path-scoped rule extension. When the run classified files, only the rule
    files among them are checked, so a rule file the run left out gets no finding.
    """
    path = str(arg_value(args, "path", ""))
    require_matches = bool(arg_value(args, "require_matches", False))
    lenient = bool(arg_value(args, "lenient", False))
    target = root / path
    if not target.is_dir():
        return CheckResult(passed=True, message=f"Directory not found: {path} (OK)")
    unresolved: list[tuple[str, str]] = []
    subjects, names = _rule_file_subjects(target, root, run_exclusions(args), classified_files)
    seen: set[Path] = set()
    for f in sorted(subjects):
        resolved = safe_resolve(f)
        if resolved in seen:
            continue
        seen.add(resolved)
        result = _validate_file_globs(
            run, f, names.get(resolved, f), root, require_matches, lenient=lenient, unresolved=unresolved
        )
        if result is not None:
            return result
    if unresolved:
        return CheckResult(
            passed=False,
            message=f"Path globs match no files: {', '.join(glob for _, glob in unresolved)}",
            occurrences=[(loc, f"Path glob `{glob}` matches no file in the project") for loc, glob in unresolved],
        )
    return CheckResult(passed=True, message="All frontmatter path entries valid")


# The path-filter keys read from a file no file type claims.
_PATH_KEYS = ("globs", "paths", "applyTo")


def _validate_file_globs(
    run: RunContext,
    f: Path,
    shown: Path,
    root: Path,
    require_matches: bool,
    *,
    lenient: bool,
    unresolved: list[tuple[str, str]],
) -> CheckResult | None:
    """Validate glob entries in a single file's frontmatter. Returns CheckResult on error, None to continue.

    ``f`` is read; findings are located under ``shown``, the name the run gives the file.
    Each glob that matches no project file is added to ``unresolved`` as ``(file:line, glob)``, on the
    line that holds it. Globs match from the project root (a leading ``/`` is dropped) against source files
    that exist, so only the built-in default folders are skipped; only the folder a glob names is walked,
    and the walk stops at the first match.
    """
    read = read_frontmatter_file(f, lenient=lenient)
    if read is None or read.block is None or read.data is None:
        return None
    key = path_filter_key(f, root, run)
    raw = read.data.get(key) if key else next((read.data[k] for k in _PATH_KEYS if read.data.get(k)), None)
    paths: Sequence[JsonValue] = split_top_level_commas(raw) if isinstance(raw, str) else as_list(raw)
    defaults = no_exclusions(root)
    for p in paths:
        if not isinstance(p, str):
            return CheckResult(passed=False, message=f"{f.name}: non-string path: {p}")
        if p.count("[") != p.count("]"):
            return CheckResult(passed=False, message=f"{f.name}: unbalanced brackets: {p}")
        if require_matches and next(walk_glob_matches(root, p, defaults), None) is None:
            unresolved.append((f"{shown.relative_to(root).as_posix()}:{_frontmatter_line(read.block, p)}", p))
    return None


def _frontmatter_line(block: FrontmatterBlock, value: str) -> int:
    """The 1-based line of the frontmatter entry holding ``value``: the list item that is ``value``, else the line
    that quotes it, else any line naming it; 0 (the file) when none does."""
    lines = block.text.split("\n")
    tests = (
        lambda line: line.strip().removeprefix("-").strip().strip("\"'") == value,
        lambda line: f'"{value}"' in line or f"'{value}'" in line,
        lambda line: value in line,
    )
    for test in tests:
        for n, line in enumerate(lines, start=block.first_line):
            if test(line):
                return n
    return 0


def count_at_most(
    _run: RunContext,
    _root: Path,
    args: CheckArgs,
    _classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that a metadata list has at most N entries.

    Reads a named metadata key from args (injected by pipeline from annotations).
    Args: threshold (int, default 0), plus the metadata key name -> list.
    """
    threshold = arg_int(args, "threshold", 0)
    items = annotation_entries(args)
    if len(items) <= threshold:
        return CheckResult(passed=True, message=f"Count {len(items)} within limit ({threshold})")
    return CheckResult(passed=False, message=f"Count {len(items)} exceeds max {threshold}")


def count_at_least(
    _run: RunContext,
    _root: Path,
    args: CheckArgs,
    _classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that a metadata list has at least N entries.

    Reads a named metadata key from args (injected by pipeline from annotations).
    Args: threshold (int, default 1), plus the metadata key name -> list.
    """
    threshold = arg_int(args, "threshold", 1)
    items = annotation_entries(args)
    if len(items) >= threshold:
        return CheckResult(passed=True, message=f"Count {len(items)} meets minimum ({threshold})")
    return CheckResult(passed=False, message=f"Count {len(items)} below minimum {threshold}")


def filename_matches_pattern(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that every target filename matches a regex pattern.

    Args: pattern (regex string), path (optional glob for file targets).
    Each non-matching file is its own occurrence, so a correctly-named
    sibling does not hide another file's bad name.
    """
    pattern = str(arg_value(args, "pattern", ""))
    if not pattern:
        return CheckResult(passed=False, message="filename_matches_pattern: no pattern specified")
    try:
        compiled = re.compile(pattern)
    except re.error as e:
        return CheckResult(passed=False, message=f"filename_matches_pattern: invalid regex: {e}")
    bad: list[tuple[str, str]] = []
    for match in get_target_files(args, classified_files, root):
        if not match.is_file():
            continue
        if not compiled.search(match.name):
            rel = match.relative_to(root).as_posix() if match.is_relative_to(root) else match.name
            bad.append((f"{rel}:0", f"{match.name}: does not match pattern {pattern}"))
    if bad:
        return CheckResult(
            passed=False,
            message=f"{len(bad)} filename(s) do not match pattern {pattern}",
            occurrences=bad,
        )
    return CheckResult(passed=True, message="All filenames match pattern")


def frontmatter_extra_keys(
    _run: RunContext,
    root: Path,
    args: CheckArgs,
    classified_files: list[ClassifiedFile],
) -> CheckResult:
    """Check that frontmatter contains only allowed keys.

    Args (via args dict):
        allowed: list of allowed key names (e.g., ["paths"])
    """
    allowed = set(str_list(arg_value(args, "allowed", [])))
    if not allowed:
        return CheckResult(passed=False, message="frontmatter_extra_keys: no allowed keys specified")
    for match in get_target_files(args, classified_files, root):
        lenient = bool(arg_value(args, "lenient", False))
        read = read_frontmatter_file(match, lenient=lenient) if match.is_file() else None
        if read is None or read.data is None:
            continue
        extra = sorted(k for k in read.data if k not in allowed)
        if extra:
            rel = match.relative_to(root).as_posix() if match.is_relative_to(root) else match.name
            keys_str = ", ".join(extra)
            allowed_str = ", ".join(sorted(allowed))
            msg = f"Unrecognized frontmatter keys: {keys_str} — only {allowed_str} is processed"
            return CheckResult(passed=False, message=msg, location=f"{rel}:1")
    return CheckResult(passed=True, message="No extra frontmatter keys")
