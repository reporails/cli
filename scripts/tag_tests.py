#!/usr/bin/env python3
"""Fill the tags a test or scenario can derive: its lane and its subsystems.

Walks `tests/` and, for every pytest `test_*` function and every behave scenario that guards at least
one module (`@pytest.mark.module(...)`, `@module:<path>`), adds the `subsys_<name>` marker
(`@subsys_<name>` tag) of each backbone subsystem covering those modules that the test lacks.
A pytest function with no lane gets the lane of its directory (`tests/unit/` -> `unit`).
Tests of the `architecture` and `contract` lanes are left alone. Module tags are never written
here: a human names what a test guards.

The script is **idempotent**: a test that already carries the tag is skipped.

Run: `uv run python scripts/tag_tests.py`
"""

from __future__ import annotations

import ast
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_tags import (
    EXEMPT_LANES,
    TagRecord,
    behave_records,
    derived_subsystem_markers,
    feature_files,
    load_backbone_subsystems,
    pytest_files,
    pytest_tests,
    registered_subsystem_markers,
)

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"

LANE_BY_DIR = {
    "tests/unit": "unit",
    "tests/integration": "integration",
    "tests/smoke": "e2e",
}

Subsystems = dict[str, tuple[str, ...]]


@dataclass
class Totals:
    tagged: int = 0
    skipped: int = 0
    unresolved: list[str] = field(default_factory=list)


def _determine_lane(rel_path: str) -> str | None:
    for dir_prefix, lane in LANE_BY_DIR.items():
        if rel_path.startswith(dir_prefix + "/"):
            return lane
    return None


def _file_has_pytest_import(tree: ast.Module) -> bool:
    for node in tree.body:
        if isinstance(node, ast.Import) and any(a.name == "pytest" for a in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and node.module == "pytest":
            return True
    return False


def _wanted(
    rec: TagRecord, dir_lane: str | None, subsystems: Subsystems, registered: frozenset[str], totals: Totals
) -> tuple[str | None, list[str]]:
    """The lane and the `subsys_*` markers to add to a record; `(None, [])` when it needs nothing."""
    add_lane = dir_lane if not rec.lanes else None
    lanes = rec.lanes or ({dir_lane} if dir_lane else set())
    if lanes & EXEMPT_LANES:
        return add_lane, []
    if not rec.modules:
        return add_lane, []
    derived = derived_subsystem_markers(rec.modules, subsystems, registered)
    if not derived and not rec.subsystems:
        totals.unresolved.append(rec.key)
    return add_lane, sorted(derived - rec.subsystems)


def _tag_pytest_file(path: Path, subsystems: Subsystems, registered: frozenset[str], totals: Totals) -> None:
    rel = path.relative_to(ROOT).as_posix()
    text = path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        print(f"{rel}: skipped - could not parse: {exc}", file=sys.stderr)
        return
    dir_lane = _determine_lane(rel)
    lines = text.split("\n")
    insertions: list[tuple[int, list[str]]] = []
    for node, rec in pytest_tests(tree, rel):
        lane, derived = _wanted(rec, dir_lane, subsystems, registered, totals)
        if not lane and not derived:
            totals.skipped += 1
            continue
        indent = " " * node.col_offset
        insert_at = (node.decorator_list[0].lineno if node.decorator_list else node.lineno) - 1
        names = [lane] if lane else []
        names.extend(derived)
        insertions.append((insert_at, [f"{indent}@pytest.mark.{n}" for n in names]))
        totals.tagged += 1
    if not insertions:
        return
    for insert_at, decorators in sorted(insertions, key=lambda t: -t[0]):
        lines[insert_at:insert_at] = decorators
    if not _file_has_pytest_import(tree):
        # Only top-level imports anchor the new `import pytest`; imports inside functions or classes do not.
        last_top_import_line = 0
        for top in tree.body:
            if isinstance(top, (ast.Import, ast.ImportFrom)):
                last_top_import_line = top.end_lineno or top.lineno
        lines.insert(last_top_import_line, "import pytest")
    path.write_text("\n".join(lines), encoding="utf-8")
    print(f"{rel}: tagged {len(insertions)}")


def _tag_feature_file(path: Path, subsystems: Subsystems, registered: frozenset[str], totals: Totals) -> None:
    rel = path.relative_to(ROOT).as_posix()
    try:
        records = behave_records(path, ROOT)
    except Exception as exc:  # behave's parser raises its own error types on a bad file
        print(f"{rel}: skipped - could not parse: {exc}", file=sys.stderr)
        return
    lines = path.read_text(encoding="utf-8").split("\n")
    added = 0
    for rec in sorted(records, key=lambda r: -r.line):
        _, derived = _wanted(rec, None, subsystems, registered, totals)
        if not derived:
            totals.skipped += 1
            continue
        header = lines[rec.line - 1]
        indent = re.match(r"\s*", header)
        lead = indent.group(0) if indent else ""
        lines.insert(rec.line - 1, lead + " ".join(f"@{m}" for m in derived))
        added += 1
    if not added:
        return
    path.write_text("\n".join(lines), encoding="utf-8")
    totals.tagged += added
    print(f"{rel}: tagged {added}")


def main() -> int:
    registered = registered_subsystem_markers(ROOT)
    try:
        subsystems = load_backbone_subsystems(ROOT)
    except ValueError as exc:
        print(f"tag_tests: {exc}", file=sys.stderr)
        return 1
    if subsystems is None:
        print("tag_tests: no .ails/backbone.yml; nothing to derive subsystems from", file=sys.stderr)
        return 1
    totals = Totals()
    for path in pytest_files(ROOT):
        _tag_pytest_file(path, subsystems, registered, totals)
    for feature in feature_files(ROOT):
        _tag_feature_file(feature, subsystems, registered, totals)
    if totals.unresolved:
        print(f"\n{len(totals.unresolved)} test(s) whose modules no registered subsystem covers (left untagged):")
        for key in totals.unresolved:
            print(f"  - {key}")
    print(f"\nTotal: {totals.tagged} tagged, {totals.skipped} left as they were")
    return 0


if __name__ == "__main__":
    sys.exit(main())
