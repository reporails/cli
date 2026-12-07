#!/usr/bin/env python3
"""Audit `tests/` for the tag floors the marker taxonomy in `pyproject.toml` declares.

Every pytest test and behave scenario outside the `architecture` and `contract` lanes carries:

- exactly one **lane** (`unit`, `integration`, `e2e`, `smoke`, `architecture`, `contract`)
- at least one **subsystem** (`subsys_*` marker, `@subsys_*` tag), registered in `pyproject.toml`
- at least one **module**: the repo-relative path of a source file it guards
  (`@pytest.mark.module("<path>", ...)`, `@module:<path>`), and the path exists

Every source file under `src/reporails_cli/`, `scripts/` and `.githooks/` is tagged by some test or
scenario git does not ignore, except the files listed in `tests/module_tag_baseline.json`, a list that
only shrinks.

Each gap prints as `path::test: reason` and the script exits 1. `--write-baseline` rewrites the
baseline from the tree; it refuses to add a module to it.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_tags import (
    LAYER_MARKERS,
    LAYER_PREFIX,
    TagRecord,
    behave_records,
    feature_files,
    git_ignored,
    module_root_gap,
    pytest_files,
    pytest_records,
    pytest_tests,
    registered_layer_markers,
    registered_subsystem_markers,
    source_modules,
)

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"
BASELINE_NAME = "module_tag_baseline.json"

# Owners that run the real mapper. A unit test that runs the mapper must carry `requires_model`,
# so a runner without the model set skips it.
MAPPER_ENTRIES = {"map_instruction_files", "map_ruleset", "apply_keyed_heal"}
INTERFACES = ROOT / "src" / "reporails_cli" / "interfaces"
MODEL_MARKER = "requires_model"
SPIED_ENTRY = "build_scope_map"
MAPPER_MODULES = (".core.mapper.", ".core.pipeline.")
MAPPER_ALIASES = {"pl", "mapping", "pipeline"}

Gap = tuple[str, str]


def _called_names(node: ast.AST, *, bare_only: bool = False) -> set[str]:
    """Names of the functions called anywhere inside `node`: `f(...)`, and `mod.f(...)` unless `bare_only`."""
    out: set[str] = set()
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call):
            continue
        func = sub.func
        if isinstance(func, ast.Name):
            out.add(func.id)
        elif isinstance(func, ast.Attribute) and not bare_only:
            out.add(func.attr)
    return out


def _patch_calls(node: ast.AST) -> list[ast.Call]:
    """The `setattr(...)`, `patch(...)` and `patch.object(...)` calls inside `node` that carry a target."""
    out: list[ast.Call] = []
    for sub in ast.walk(node):
        if not (isinstance(sub, ast.Call) and sub.args):
            continue
        func = sub.func
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
        owner = func.value if isinstance(func, ast.Attribute) else None
        owner_name = owner.id if isinstance(owner, ast.Name) else owner.attr if isinstance(owner, ast.Attribute) else ""
        if name in {"setattr", "patch"} or (name == "object" and owner_name == "patch"):
            out.append(sub)
    return out


def _stubs_mapper(node: ast.AST) -> bool:
    """Whether a test replaces a part of the mapper or its pipeline (`monkeypatch.setattr` / `patch`).

    A target is the dotted string (`"reporails_cli.core.mapper.daemon.start_daemon"`), a mapper entry
    replaced where a consumer imported it (`"reporails_cli.interfaces.mcp.tools.map_instruction_files"`),
    or the module the test imported the pipeline as (`pl`, `mapping`)."""
    for call in _patch_calls(node):
        target = call.args[0]
        if isinstance(target, ast.Constant) and isinstance(target.value, str):
            if any(part in target.value for part in MAPPER_MODULES):
                return True
            if target.value.rpartition(".")[2] in MAPPER_ENTRIES:
                return True
        elif isinstance(target, ast.Name) and target.id in MAPPER_ALIASES:
            return True
    return False


def _names_spied_entry(node: ast.AST, real: set[str]) -> bool:
    """Whether `node` refers to the real `build_scope_map`, by attribute, name or a name bound to it."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and sub.attr == SPIED_ENTRY:
            return True
        if isinstance(sub, ast.Name) and (sub.id == SPIED_ENTRY or sub.id in real):
            return True
    return False


def _spies_on_scope_map(node: ast.AST) -> bool:
    """Whether a function replaces `build_scope_map` with something that calls through to the real one
    (`wraps=`, or a replacement that uses the real function or a name bound to it); such a test needs
    the mapper to produce the records it reads. A replacement that never reaches the real function is a stub."""
    real: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Assign) and _names_spied_entry(sub.value, real):
            real.update(t.id for t in sub.targets if isinstance(t, ast.Name))
        elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and _names_spied_entry(sub, real):
            real.add(sub.name)
    for call in _patch_calls(node):
        named = [a.value for a in call.args[:2] if isinstance(a, ast.Constant) and isinstance(a.value, str)]
        if SPIED_ENTRY not in {n.rpartition(".")[2] for n in named}:
            continue
        replacement = [*call.args[1:], *(k.value for k in call.keywords)]
        if any(k.arg == "wraps" for k in call.keywords) or any(_names_spied_entry(r, real) for r in replacement):
            return True
    return False


def _functions(body: list[ast.stmt]) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [n for n in body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def _reaching(body: list[ast.stmt], entries: set[str]) -> set[str]:
    """Function names in `body` that reach an entry, directly or through each other.

    Entries match by name, called bare or as `mod.f(...)`; other functions of the body are
    followed only through bare-name calls, so `obj._run(...)` never matches a helper `_run`."""
    funcs = _functions(body)
    reaching = {f.name for f in funcs if _called_names(f) & entries}
    grew = True
    while grew:
        grew = False
        for f in funcs:
            if f.name not in reaching and _called_names(f, bare_only=True) & reaching:
                reaching.add(f.name)
                grew = True
    return reaching


def _src_entries() -> set[str]:
    """The mapper owners plus the interface functions that call one directly, so a test that goes through
    an interface wrapper is covered."""
    entries = set(MAPPER_ENTRIES)
    for path in sorted(INTERFACES.rglob("*.py")):
        try:
            body = ast.parse(path.read_text(encoding="utf-8")).body
        except (SyntaxError, UnicodeDecodeError):
            continue
        entries |= {f.name for f in _functions(body) if _called_names(f, bare_only=True) & MAPPER_ENTRIES}
    return entries


def _module_path_gap(module: str, line: int) -> str | None:
    """Why a module tag value is not an existing source file under the tag library's roots, or None when it is."""
    if reason := module_root_gap(module):
        return f"{reason} (line {line})"
    if not (ROOT / module).is_file():
        return f"module path does not exist: {module}"
    return None


def _record_gaps(rec: TagRecord, allowed_subsys: set[str], *, behave: bool) -> list[Gap]:
    """Tagging gaps of one test or scenario: lane, subsystem and module floors, registration, module paths."""
    gaps: list[Gap] = []
    lane, subsys, module = (
        ("lane tag", "@subsys_ tag", "@module: tag") if behave else ("lane marker", "subsys_* marker", "module marker")
    )
    if not rec.lanes:
        gaps.append((rec.key, f"no {lane}"))
    elif len(rec.lanes) > 1:
        gaps.append((rec.key, f"multiple lanes: {sorted(rec.lanes)}"))
    if not rec.exempt:
        if not rec.subsystems:
            gaps.append((rec.key, f"no {subsys}"))
        if not rec.modules:
            gaps.append((rec.key, f"no {module}"))
    unknown = rec.subsystems - allowed_subsys
    if unknown:
        gaps.append((rec.key, f"unknown subsystem tag(s): {sorted(unknown)}"))
    gaps.extend((rec.key, reason) for m in sorted(rec.modules) if (reason := _module_path_gap(m, rec.line)))
    gaps.extend(
        (rec.key, f"{name} mark set inside pytest.param at line {line}: tag the test, not one case")
        for line, name in rec.case_marks
    )
    gaps.extend(
        (rec.key, f"hand-written {m} mark: layers are derived from the module tags at collection")
        for m in sorted(rec.markers)
        if m.startswith(LAYER_PREFIX)
    )
    return gaps


def _layer_registration_gaps(registered: frozenset[str]) -> list[Gap]:
    """The derived `layer_*` marks `pyproject.toml` must register, and registered ones no layer derives."""
    gaps: list[Gap] = []
    if missing := LAYER_MARKERS - registered:
        gaps.append(("pyproject.toml", f"{', '.join(sorted(missing))} not registered in pyproject.toml"))
    if extra := registered - LAYER_MARKERS:
        gaps.append(("pyproject.toml", f"{', '.join(sorted(extra))} registered but no layer derives it"))
    return gaps


def _audit_file(path: Path, allowed_subsys: set[str], entries: set[str]) -> list[Gap]:
    """Return list of `(function_label, reason)` for tagging gaps of a pytest file."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (SyntaxError, UnicodeDecodeError) as exc:
        return [(str(path), f"could not parse: {exc}")]

    gaps: list[Gap] = []
    in_unit = "unit" in path.relative_to(TESTS).parts[:1]
    helpers = _reaching(tree.body, entries)
    spies = {f.name for f in _functions(tree.body) if _spies_on_scope_map(f)}
    for node, rec in pytest_tests(tree, path.relative_to(ROOT).as_posix()):
        reaches = _called_names(node) & entries or _called_names(node, bare_only=True) & helpers
        params = {a.arg for a in node.args.args + node.args.kwonlyargs}
        spies_map = _spies_on_scope_map(node) or (_called_names(node, bare_only=True) | params) & spies
        if in_unit and ((reaches and not _stubs_mapper(node)) or spies_map) and MODEL_MARKER not in rec.markers:
            gaps.append((rec.key, "runs the mapper without requires_model"))
        gaps.extend(_record_gaps(rec, allowed_subsys, behave=False))
    return gaps


def _audit_feature(path: Path, allowed_subsys: set[str]) -> tuple[list[Gap], list[TagRecord]]:
    """Tagging gaps of a feature file's scenarios, and their records."""
    try:
        records = behave_records(path, ROOT)
    except Exception as exc:  # behave's parser raises its own error types on a bad file
        return [(path.relative_to(ROOT).as_posix(), f"could not parse: {exc}")], []
    gaps: list[Gap] = []
    for rec in records:
        gaps.extend(_record_gaps(rec, allowed_subsys, behave=True))
    return gaps, records


def _read_baseline() -> set[str]:
    path = TESTS / BASELINE_NAME
    if not path.exists():
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    return set(data.get("untagged_modules", []))


def _untagged_modules(records: list[TagRecord]) -> set[str]:
    """The source modules no record tags; a source file git ignores is not one a clean checkout holds."""
    tagged: set[str] = set().union(*(r.modules for r in records)) if records else set()
    modules = source_modules(ROOT)
    ignored = {p.relative_to(ROOT).as_posix() for p in git_ignored([ROOT / m for m in modules], ROOT)}
    return set(modules) - ignored - tagged


def _floor_gaps(untagged: set[str], baseline: set[str]) -> list[Gap]:
    """Source modules newly untagged, and baseline entries that no longer belong (tagged or gone)."""
    gaps: list[Gap] = [(m, "src module no test or scenario is tagged with") for m in sorted(untagged - baseline)]
    gaps.extend(
        (m, f"stale entry in tests/{BASELINE_NAME}; run check_test_markers.py --write-baseline")
        for m in sorted(baseline - untagged)
    )
    return gaps


def _count_tests(path: Path) -> int:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (SyntaxError, UnicodeDecodeError):
        return 0
    return sum(
        1
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")
    )


def _print_summary(gaps: list[Gap], total_tests: int, files_audited: int) -> None:
    for label, reason in gaps:
        print(f"{label}: {reason}")
    by_reason: dict[str, int] = {}
    for _, reason in gaps:
        bucket = reason.split(":")[0]
        by_reason[bucket] = by_reason.get(bucket, 0) + 1
    print(f"\ncheck_test_markers: {len(gaps)} gap(s) across {total_tests} test(s) in {files_audited} file(s)")
    print("\nBy reason:")
    for reason, count in sorted(by_reason.items(), key=lambda t: -t[1]):
        print(f"  {count:4d}  {reason}")


def _scan(allowed_subsys: set[str]) -> tuple[list[Gap], list[TagRecord], int, int]:
    """Gaps of every pytest file and feature file, the records the module floor counts, test total, file total.

    The floor counts no record of a file git ignores: a clean checkout does not hold that file, so its
    tags would pass the floor here and fail it there."""
    entries = _src_entries()
    gaps: list[Gap] = []
    records: list[TagRecord] = []
    total_tests = 0
    pytest_paths = pytest_files(ROOT)
    features = feature_files(ROOT)
    ignored = git_ignored([*pytest_paths, *features], ROOT)
    for path in pytest_paths:
        file_gaps = _audit_file(path, allowed_subsys, entries)
        gaps.extend(file_gaps)
        total_tests += _count_tests(path)
        if path in ignored or any(reason.startswith("could not parse") for _, reason in file_gaps):
            continue  # unparsable: reported above, it holds no records
        records.extend(pytest_records(path, ROOT))
    for feature in features:
        found, recs = _audit_feature(feature, allowed_subsys)
        gaps.extend(found)
        if feature not in ignored:
            records.extend(recs)
        total_tests += len(recs)
    return gaps, records, total_tests, len(pytest_paths) + len(features)


def _write_baseline(records: list[TagRecord]) -> int:
    untagged = _untagged_modules(records)
    path = TESTS / BASELINE_NAME
    grown = untagged - _read_baseline() if path.exists() else set()
    if grown:
        for module in sorted(grown):
            print(f"{module}: would grow tests/{BASELINE_NAME}; tag a test with this module instead")
        return 1
    path.write_text(json.dumps({"untagged_modules": sorted(untagged)}, indent=2) + "\n", encoding="utf-8")
    print(f"check_test_markers: wrote {len(untagged)} untagged module(s) to tests/{BASELINE_NAME}")
    return 0


def main() -> int:
    if not TESTS.is_dir():
        print(f"check_test_markers: {TESTS} missing")
        return 0
    allowed_subsys = set(registered_subsystem_markers(ROOT))
    if not allowed_subsys:
        print("check_test_markers: no subsys_* markers registered in pyproject.toml")
        return 0

    gaps, records, total_tests, files_audited = _scan(allowed_subsys)
    if "--write-baseline" in sys.argv:
        return _write_baseline(records)
    gaps.extend(_floor_gaps(_untagged_modules(records), _read_baseline()))
    gaps.extend(_layer_registration_gaps(registered_layer_markers(ROOT)))

    if not gaps:
        print(f"check_test_markers: {total_tests} test(s) across {files_audited} file(s); all tagged correctly")
        return 0
    _print_summary(gaps, total_tests, files_audited)
    return 1


if __name__ == "__main__":
    sys.exit(main())
