#!/usr/bin/env python3
"""Map each upper-tier behave scenario to the `src/reporails_cli` lines it executes.

    uv run python scripts/scenario_coverage.py build --out <map.json> [--tags=-api] [--workers N]
        [--timeout SECONDS] [tests/behave/<name>.feature ...]

The map records which `src/reporails_cli` lines the behave process and every process it starts run, attributed
per scenario: `{ "<relpath>": { "<line>": ["<feature>:<line>", ...] } }`. It feeds `mutation_probe.py
--scenarios-from`: a scenario that never executes a mutated line cannot kill that mutant. A line run outside any
scenario (imports, `before_all`) is attributed to every scenario of its behave process. Each scenario starts with the
function caches of `src/reporails_cli` and of `tests` empty, so a cached body counts for every scenario that calls
it, as when each scenario runs in a process of its own.

Options:
    --out PATH       where the map is written (required)
    --tags=EXPR      behave tag filter, e.g. --tags=-api
    --workers N      behave processes to share the scenarios over (default: behave_parallel's)
    --timeout S      build deadline in seconds (default 1700); at the deadline the unfinished behave processes
                     are stopped, the data they saved is kept, and their scenarios are reported as not green
    <name>.feature   with feature paths only those feature files are mapped; with none, every feature file is

Coverage documentation: https://coverage.readthedocs.io/en/7.13.1/contexts.html (contexts),
https://coverage.readthedocs.io/en/7.13.1/subprocess.html (measuring subprocesses).
"""

from __future__ import annotations

import argparse
import functools
import gc
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Protocol

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import behave_parallel  # noqa: E402  # sibling script, found through the path entry above
import test_coverage_map  # noqa: E402  # sibling script, the owner of the coverage-data reader
from behave.formatter.base import Formatter  # noqa: E402

ROOT = behave_parallel.ROOT
FEATURES = behave_parallel.FEATURES
SOURCE = ROOT / "src" / "reporails_cli"
VENV_BIN = Path(sys.executable).parent
_CONFIG_ENV = "COVERAGE_PROCESS_CONFIG"
_FORMATTER = "scenario_coverage:ScenarioContext"
DEFAULT_TIMEOUT = 1700.0  # seconds; leaves time to write the map before a 30-minute outer limit
_CACHE_WRAPPER = type(functools.lru_cache(maxsize=None)(lambda: None))  # what `cache` and `lru_cache` return

Units = list[behave_parallel.Unit]


class TagExpression(Protocol):
    """What this script reads of a behave tag expression."""

    def check(self, tags: list[str]) -> bool: ...


class RunningScenario(Protocol):
    """What the formatter reads of the scenario behave is about to run."""

    filename: str
    line: int


def scenario_ids(tags: str | None, features: list[Path] | None = None) -> list[str]:
    """Every runnable scenario (an outline example counts once) of `features` (default: every feature file) that
    `tags` keeps, as `<feature relpath>:<line>`."""
    expression = _tag_expression(tags)
    ids: list[str] = []
    for path in features or sorted(FEATURES.glob("*.feature")):
        rel = path.relative_to(ROOT).as_posix()
        ids.extend(
            f"{rel}:{scenario.line}"
            for scenario, _ in behave_parallel.feature_scenarios(path)
            if expression is None or expression.check([str(t) for t in scenario.effective_tags])
        )
    return ids


def feature_paths(args: list[str]) -> list[Path] | None:
    """The feature files the `<path>.feature` arguments name (None: no argument, every feature file).

    The arguments are read as `behave_parallel.split_args` reads them. An argument no feature file answers to, or a
    feature named only with a scenario line, is refused by name.
    """
    paths, lines, unknown = behave_parallel.split_args(args)
    if unknown:
        raise SystemExit(f"unknown feature file {unknown[0]!r}: name an existing tests/behave/<name>.feature")
    if lines:
        path, picked = min(lines.items())
        raise SystemExit(f"{path.name}:{min(picked)}: name the whole feature file, scenarios are picked with --tags")
    return paths or None


def _tag_expression(tags: str | None) -> TagExpression | None:
    """The behave tag expression of a `--tags=<expr>` argument; an unparsable one is refused."""
    from behave.tag_expression import make_tag_expression
    from cucumber_tag_expressions.parser import TagExpressionError

    if not tags:
        return None
    try:
        expression: TagExpression = make_tag_expression([tags[len("--tags=") :]])
    except TagExpressionError as exc:
        raise SystemExit(f"unknown --tags expression {tags!r}: {exc}") from exc
    return expression


def unit_id(unit: behave_parallel.Unit) -> str:
    """The scenario id of a unit: `<feature relpath>:<line>`."""
    return f"{(FEATURES / unit[0]).relative_to(ROOT).as_posix()}:{unit[1]}"


def _clear_own_caches() -> None:
    """Empty every `functools` cache (a function, a method or a nested function) defined in a file under SOURCE or
    the repository's `tests` folder; caches defined anywhere else (behave, coverage, the standard library) keep
    their entries."""
    roots = (SOURCE, ROOT / "tests")
    for obj in gc.get_objects():
        if type(obj) is not _CACHE_WRAPPER:
            continue
        # The defining module's `__file__`, not the code's filename: behave compiles a step file under a path
        # relative to the working folder but gives its globals the absolute one.
        defined_in = getattr(getattr(obj, "__wrapped__", None), "__globals__", {}).get("__file__")
        if isinstance(defined_in, str) and any(Path(defined_in).is_relative_to(root) for root in roots):
            obj.cache_clear()


def _enter(context: str, original: str | None) -> None:
    """Label what this process and its children run next with `context` ("" is the empty context).

    A scenario starts with the function caches of the package and of the test suite empty, as in a process of its
    own, so the bodies an earlier scenario of the same process filled a cache from run again and count for it too.
    """
    from coverage import Coverage
    from coverage.config import CoverageConfig

    cov = Coverage.current()
    if cov is None:
        raise RuntimeError("scenario labelling needs coverage running in the behave process")
    if context:
        _clear_own_caches()
    cov.switch_context(context)
    # The `sysmon` core records a line once and then stops watching it; without this a line a scenario ran in this
    # process that an earlier scenario already ran would be missing from the later one.
    sys.monitoring.restart_events()
    if not context:
        if original is None:
            os.environ.pop(_CONFIG_ENV, None)
        else:
            os.environ[_CONFIG_ENV] = original
        return
    config = CoverageConfig.deserialize(cov.config.serialize())
    config.context = context
    os.environ[_CONFIG_ENV] = config.serialize()


class ScenarioContext(Formatter):  # type: ignore[misc]
    """Behave formatter that labels each scenario's coverage; it writes no output."""

    name = "scenario-coverage"
    description = "Switch the coverage context to the running scenario id"

    def __init__(self, stream_opener: object, config: object) -> None:
        super().__init__(stream_opener, config)
        self._original = os.environ.get(_CONFIG_ENV)

    def scenario(self, scenario: RunningScenario) -> None:
        rel = Path(scenario.filename).resolve().relative_to(ROOT).as_posix()
        _enter(f"{rel}:{scenario.line}", self._original)

    def eof(self) -> None:
        _enter("", self._original)


def _rcfile(work: Path) -> Path:
    rc = work / "coveragerc"
    # `core = sysmon` measures through `sys.monitoring` (https://coverage.readthedocs.io/en/7.13.1/config.html#run-core),
    # which Python 3.12 runs well under the default C tracer's cost; the contexts here are set through the API.
    # `patch = subprocess, _exit, fork` and `sigterm = True` keep the data of child, forked and stopped processes.
    rc.write_text(
        f"[run]\nparallel = True\ncore = sysmon\nsource = {SOURCE}\npatch = subprocess, _exit, fork\nsigterm = True\n",
        encoding="utf-8",
    )
    return rc


def _bucket_env(rc: Path, data_dir: Path) -> dict[str, str | None]:
    """What one bucket's behave process gets over the inherited environment (None drops a variable)."""
    return {
        "VIRTUAL_ENV": None,
        "PATH": f"{VENV_BIN}{os.pathsep}{os.environ.get('PATH', '')}",
        "PYTHONPATH": os.pathsep.join(p for p in (str(HERE), os.environ.get("PYTHONPATH", "")) if p),
        "COVERAGE_PROCESS_START": str(rc),
        "COVERAGE_FILE": str(data_dir / ".coverage"),
        "PYTHONDONTWRITEBYTECODE": "1",
        # `mutation_probe.py --cmd behave` runs without an encode budget; the map keeps the branches it executes.
        "BEHAVE_ENCODE_WORKERS": None,
    }


def read_bucket(data_dir: Path, rc: Path, ids: list[str]) -> dict[str, dict[str, list[str]]]:
    """Combine one bucket's coverage data; (file relpath -> line -> the scenario ids of the bucket that ran it).

    A line recorded under the empty context belongs to every scenario of the bucket.
    """
    from coverage import Coverage
    from coverage.exceptions import NoDataError

    cov = Coverage(data_file=str(data_dir / ".coverage"), config_file=str(rc))
    try:
        cov.combine(data_paths=[str(data_dir)], strict=True, keep=False)
    except NoDataError:
        return {}

    def scenarios_of(contexts: Iterable[str]) -> list[str]:
        seen = set(contexts)
        ran = seen - {""}
        return sorted(ran | set(ids) if "" in seen else ran)

    mapping: dict[str, dict[str, list[str]]] = test_coverage_map.read_map(
        data_dir / ".coverage", SOURCE, ROOT, scenarios_of
    )
    return mapping


def _merge(mapping: dict[str, dict[str, list[str]]], found: dict[str, dict[str, list[str]]]) -> None:
    """Fold one bucket's map into `mapping`, each line's ids sorted."""
    for rel, per_line in found.items():
        merged = mapping.setdefault(rel, {})
        for line, ids in per_line.items():
            merged[line] = sorted({*merged.get(line, []), *ids})


def _not_green(work: Path, units: Units, codes: list[int]) -> list[str]:
    """One warning per scenario whose JUnit status is neither passed nor skipped, and per bucket that exited
    non-zero."""
    cases = behave_parallel.read_cases(sorted(work.glob("worker-*/TESTS-*.xml")))
    items: list[str] = []
    for unit in units:
        status = cases.get((Path(unit[0]).stem, unit[2]), (0.0, "missing"))[1]
        if status not in ("passed", "skipped"):
            items.append(f"{unit_id(unit)} ({status})")
    items.extend(f"behave process {i} (exit {code})" for i, code in enumerate(codes) if code)
    return items


def build(
    out: Path, tags: str | None, workers: int, features: list[Path] | None = None, timeout: float = DEFAULT_TIMEOUT
) -> int:
    paths = features or sorted(FEATURES.glob("*.feature"))
    wanted = set(scenario_ids(tags, paths))
    units = [u for u in behave_parallel.scenario_units(paths) if unit_id(u) in wanted]
    if not units:
        raise SystemExit(f"no scenario left to run (tags: {tags or 'none'})")
    buckets = behave_parallel.balance(units, behave_parallel.previous_times(), workers)
    work = Path(tempfile.mkdtemp(prefix="scenario-coverage-"))
    rc = _rcfile(work)
    mapping: dict[str, dict[str, list[str]]] = {}
    started = time.monotonic()
    print(f"{len(units)} scenarios, {len(buckets)} behave processes", flush=True)
    procs: list[subprocess.Popen[bytes]] = []
    try:
        with behave_parallel.stopped_on_exit(procs):
            run_dir = work / "run"
            run_dir.mkdir()
            for i, bucket in enumerate(buckets):
                data_dir = work / f"cov-{i}"
                data_dir.mkdir()
                env = _bucket_env(rc, data_dir)
                procs.append(behave_parallel.run_bucket(i, bucket, ["-f", _FORMATTER], run_dir, env))
            codes: list[int] = []
            for i, proc in enumerate(procs):
                try:
                    codes.append(proc.wait(timeout=max(0.0, started + timeout - time.monotonic())))
                except subprocess.TimeoutExpired:
                    print(f"build deadline of {timeout:.0f}s reached: stopping the unfinished processes", flush=True)
                    behave_parallel.stop_group(*procs)
                    codes.append(proc.wait())
                _merge(mapping, read_bucket(work / f"cov-{i}", rc, [unit_id(u) for u in buckets[i]]))
                print(f"  {i + 1}/{len(procs)} processes {time.monotonic() - started:.0f}s", flush=True)
            failed = _not_green(run_dir, units, codes)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    out.write_text(json.dumps(mapping, sort_keys=True), encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size} bytes, {len(mapping)} files) in {time.monotonic() - started:.0f}s")
    for item in failed:
        print(f"WARNING scenario not green under coverage: {item}", file=sys.stderr)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build", help="build the scenario -> line map")
    b.add_argument("features", nargs="*", help="tests/behave/<name>.feature files to map (default: every feature)")
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--tags", help="behave tag filter, e.g. --tags=-api")
    b.add_argument("--workers", type=int, default=behave_parallel.WORKERS)
    b.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="build deadline in seconds")
    args, extra = parser.parse_known_args()
    tags = args.tags or next((e for e in extra if e.startswith("--tags=")), None)
    if tags and not tags.startswith("--tags="):
        tags = f"--tags={tags}"
    return build(args.out, tags, args.workers, feature_paths(args.features), args.timeout)


if __name__ == "__main__":
    raise SystemExit(main())
