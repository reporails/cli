#!/usr/bin/env python3
"""Map each pytest test to the `src/reporails_cli` lines it executes.

    uv run python scripts/test_coverage_map.py build --out <map.json> [--source src/reporails_cli] [pytest args]

The pytest-side twin of `scripts/scenario_coverage.py`: the map has the same shape
(`{ "<src relpath>": { "<line>": ["<test id>", ...] } }`), so one reader serves both. One pytest
run executes the chosen tests under `coverage` with a dynamic context per test
(`--cov-context=test`); the map is read back through `CoverageData.contexts_by_lineno`, and the test
id is the pytest node id (`tests/unit/test_x.py::TestC::test_a[param]`; the `|run`, `|setup` and
`|teardown` phases of one test fold into its id). Everything after the known flags goes to pytest.

The phase is kept in a second file, `<out stem>.owners.json` (`{test id: {src relpath: run-line count}}`):
it counts only the `|run` lines of each test, so a fixture that every test uses (an autouse home
isolation) does not make its code every test's. Ownership readers use it and never the folded map.

A sidecar `<out stem>.tests.json` lists every collected node id, so a reader can name the tests that
reach no source line. Only in-process lines are measured: a test that drives `ails` through a
subprocess reaches the code through the behave map, not this one.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable
from pathlib import Path

_DEFAULT_SOURCE = "src/reporails_cli"
_PHASES = ("|run", "|setup", "|teardown")
# pytest exit codes that still leave a usable coverage file: 0 all green, 1 some tests failed.
_USABLE_EXIT = (0, 1)


def owners_path(out: Path) -> Path:
    """The per-test run-line counts that sit beside the map `out`."""
    return out.with_suffix(".owners.json")


def run_line_counts(contexts: dict[str, dict[str, list[str]]]) -> dict[str, dict[str, int]]:
    """`{test id: {src relpath: lines}}` from `{relpath: {line: [raw contexts]}}`, counting `|run` contexts only."""
    counts: dict[str, dict[str, int]] = {}
    for rel, per_line in contexts.items():
        for line_contexts in per_line.values():
            for test_id in {c[: -len("|run")] for c in line_contexts if c.endswith("|run") and len(c) > len("|run")}:
                per_file = counts.setdefault(test_id, {})
                per_file[rel] = per_file.get(rel, 0) + 1
    return counts


def sidecar_path(out: Path) -> Path:
    """The collected-node-id list that sits beside the map `out`."""
    return out.with_suffix(".tests.json")


def context_test_id(context: str) -> str | None:
    """The node id a coverage context names; None for the empty (import-time) context."""
    for phase in _PHASES:
        if context.endswith(phase):
            context = context[: -len(phase)]
    return context or None


def test_ids(contexts: Iterable[str]) -> list[str]:
    """The sorted test ids of the contexts one line was run under (`context_test_id`)."""
    return sorted({tid for tid in map(context_test_id, contexts) if tid})


def read_map(
    data_file: Path,
    source: Path,
    root: Path,
    ids_of: Callable[[Iterable[str]], list[str]] = test_ids,
) -> dict[str, dict[str, list[str]]]:
    """`{relpath: {line: [ids]}}` for the measured files under `source`; `ids_of` names the ids of a line's contexts.

    A line with no id is left out.
    """
    from coverage import CoverageData

    data = CoverageData(basename=str(data_file))
    data.read()
    mapping: dict[str, dict[str, list[str]]] = {}
    for file in sorted(data.measured_files()):
        path = Path(file)
        if not path.is_relative_to(source):
            continue
        per_line: dict[str, list[str]] = {}
        for line, contexts in sorted(data.contexts_by_lineno(file).items()):
            ids = ids_of(contexts)
            if ids:
                per_line[str(line)] = ids
        mapping[path.relative_to(root).as_posix()] = per_line
    return mapping


def read_owners(data_file: Path, source: Path, root: Path) -> dict[str, dict[str, int]]:
    """`{test id: {relpath: run-line count}}` for the measured files under `source`."""
    from coverage import CoverageData

    data = CoverageData(basename=str(data_file))
    data.read()
    contexts: dict[str, dict[str, list[str]]] = {}
    for file in sorted(data.measured_files()):
        path = Path(file)
        if path.is_relative_to(source):
            per_line = data.contexts_by_lineno(file)
            contexts[path.relative_to(root).as_posix()] = {str(n): list(c) for n, c in per_line.items()}
    return run_line_counts(contexts)


def collect_ids(pytest_args: list[str], root: Path) -> list[str]:
    """Every node id pytest collects for `pytest_args`, in collection order."""
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            "-p",
            "no:randomly",
            "-p",
            "no:cacheprovider",
            *pytest_args,
        ],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    return [line.strip() for line in proc.stdout.splitlines() if "::" in line and not line.startswith(" ")]


def build(out: Path, source: str, pytest_args: list[str]) -> int:
    root = Path.cwd().resolve()
    source_path = (root / source).resolve()
    if not source_path.is_dir():
        print(f"ERROR: source folder {source} does not exist under {root}", file=sys.stderr)
        return 2
    work = Path(tempfile.mkdtemp(prefix="test-coverage-map-"))
    started = time.monotonic()
    env = {**os.environ, "COVERAGE_FILE": str(work / ".coverage"), "PYTHONDONTWRITEBYTECODE": "1"}
    cmd = [
        sys.executable, "-m", "pytest", f"--cov={source}", "--cov-context=test", "--cov-report=",
        "-p", "no:randomly", "-p", "no:cacheprovider", "-q", *pytest_args,
    ]  # fmt: skip
    try:
        print(f"building test map: {' '.join(pytest_args) or '(pytest defaults)'}", flush=True)
        proc = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True, check=False)
        if proc.returncode not in _USABLE_EXIT:
            print(f"ERROR: pytest exited {proc.returncode}; no map written\n{proc.stdout[-2000:]}", file=sys.stderr)
            return 1
        mapping = read_map(work / ".coverage", source_path, root)
        owners = read_owners(work / ".coverage", source_path, root)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    out.write_text(json.dumps(mapping, sort_keys=True), encoding="utf-8")
    owners_path(out).write_text(json.dumps(owners, sort_keys=True), encoding="utf-8")
    ids = collect_ids(pytest_args, root)
    sidecar_path(out).write_text(json.dumps(ids), encoding="utf-8")
    print(
        f"wrote {out} ({out.stat().st_size} bytes, {len(mapping)} files) and "
        f"{sidecar_path(out).name} ({len(ids)} tests) in {time.monotonic() - started:.0f}s"
    )
    if proc.returncode != 0:
        print("WARNING tests not green under coverage:\n" + proc.stdout[-1500:], file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build", help="build the test -> line map")
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--source", default=_DEFAULT_SOURCE, help="source folder to measure (default: %(default)s)")
    args, extra = parser.parse_known_args(argv)
    return build(args.out, args.source, extra)


if __name__ == "__main__":
    raise SystemExit(main())
