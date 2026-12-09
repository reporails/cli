"""Run the behave feature files in concurrent processes and print one summary.

Usage: uv run python scripts/behave_parallel.py [tests/behave/<name>.feature[:<line>] ...]
       [extra behave args, e.g. --tags=-api]

Existing `.feature` paths (absolute, or relative to the cwd or the repo root) select the feature files to
run; every other argument goes to behave. With no path, every feature file runs. A path followed by
`:<line>` selects the scenario that starts on that line or holds it among its steps (an outline example counts
as one scenario; the header or a step line of an outline selects every example, a background step line every
scenario of its feature); only the selected scenarios run, balanced across the processes like a whole feature's.
A feature named both whole and with a line runs whole.

Each process runs its own subset of scenarios with its own JUnit output; the
scenarios are balanced longest-first from the previous run's JUnit times when present.
Exits non-zero when any process fails.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Protocol

ROOT = Path(__file__).resolve().parents[1]
FEATURES = ROOT / "tests" / "behave"
JUNIT = ROOT / "tmp" / "behave-junit"
WORKERS = max(1, min(4, (os.cpu_count() or 2) // 2))


Unit = tuple[str, int, str]  # (feature file name, scenario line, scenario name)


def scenario_units(features: list[Path], lines: dict[Path, frozenset[int]] | None = None) -> list[Unit]:
    """Every runnable scenario (an outline example counts once) as (file, line, name).

    A feature that `lines` names contributes only the scenarios holding those lines (`scenarios_holding`); a line
    no scenario holds is refused.
    """
    wanted = lines or {}
    units: list[Unit] = []
    for path in features:
        if path not in wanted:
            units += [(path.name, scenario.line, scenario.name) for scenario, _ in feature_scenarios(path)]
            continue
        held, missing = scenarios_holding(path, wanted[path])
        if missing:
            raise SystemExit(f"{path.name}:{missing[0]}: no scenario holds that line")
        units += [(path.name, scenario.line, scenario.name) for scenario in held]
    return units


class Step(Protocol):
    """What these scripts read of a parsed behave step."""

    line: int
    name: str


class Scenario(Protocol):
    """What these scripts read of a parsed behave scenario (an outline example counts as one)."""

    line: int
    name: str
    effective_tags: Iterable[object]


def walk_feature(path: Path) -> list[tuple[Scenario, list[Step], list[int]]]:
    """Every runnable scenario of the feature at `path` (an outline example counts once) with every step it runs
    (the background steps of its feature or rule, then its own) and the lines it starts on: its own, and for an
    outline example also its outline's header line."""
    from behave.model import ScenarioOutline
    from behave.parser import parse_file

    walked: list[tuple[Scenario, list[Step], list[int]]] = []
    outline_of: dict[int, int] = {}
    for item in parse_file(str(path)).walk_scenarios(with_outlines=True):
        if isinstance(item, ScenarioOutline):
            outline_of |= {id(example): item.line for example in item.scenarios}
            continue
        starts = [item.line] + ([outline_of[id(item)]] if id(item) in outline_of else [])
        walked.append((item, list(item.all_steps), starts))
    return walked


def feature_scenarios(path: Path) -> list[tuple[Scenario, list[Step]]]:
    """Every runnable scenario of the feature at `path` (an outline example counts once) with every step it runs:
    the background steps of its feature (or rule), then its own."""
    return [(scenario, steps) for scenario, steps, _ in walk_feature(path)]


def holds_line(start: int, steps: list[int], line: int) -> bool:
    """Whether a scenario starting on `start` and running steps on `steps` holds `line`: its start, one of its
    steps, or a line between its start and its last step."""
    return line == start or line in steps or bool(steps and start <= line <= max(steps))


def scenarios_holding(path: Path, lines: Iterable[int]) -> tuple[list[Scenario], list[int]]:
    """The scenarios of the feature at `path` that hold any of `lines` (`holds_line`), and the lines none holds.

    A background step is run by every scenario of its feature, so its line selects them all; an outline's header
    line (where its tags are written) and its steps are run by each of its examples, so they select them all.
    """
    wanted = sorted(set(lines))
    held: list[Scenario] = []
    found: set[int] = set()
    for scenario, steps, starts in walk_feature(path):
        step_lines = [step.line for step in steps]
        mine = {n for n in wanted if any(holds_line(start, step_lines, n) for start in starts)}
        if mine:
            held.append(scenario)
            found |= mine
    return held, [n for n in wanted if n not in found]


def previous_times() -> dict[tuple[str, str], float]:
    """(feature stem, scenario name) -> seconds from the last run's JUnit files."""
    return {key: seconds for key, (seconds, _) in read_cases(sorted(JUNIT.glob("TESTS-*.xml"))).items()}


def balance(units: list[Unit], times: dict[tuple[str, str], float], workers: int) -> list[list[Unit]]:
    """Longest-first greedy over scenarios: each goes to the currently lightest bucket.

    A scenario with no recorded time weighs the mean of its feature's recorded ones, else 1 second.
    """
    by_feature: dict[str, list[float]] = {}
    for (stem, _), seconds in times.items():
        by_feature.setdefault(stem, []).append(seconds)

    def weight(unit: Unit) -> float:
        stem = Path(unit[0]).stem
        if (stem, unit[2]) in times:
            return times[(stem, unit[2])]
        known = by_feature.get(stem)
        return sum(known) / len(known) if known else 1.0

    buckets: list[list[Unit]] = [[] for _ in range(workers)]
    loads = [0.0] * workers
    for unit in sorted(units, key=lambda u: (-weight(u), u[0], u[1])):
        lightest = loads.index(min(loads))
        buckets[lightest].append(unit)
        loads[lightest] += weight(unit)
    return [sorted(b) for b in buckets if b]


def run_bucket(
    index: int, units: list[Unit], extra: list[str], out_dir: Path, env: Mapping[str, str | None] | None = None
) -> subprocess.Popen[bytes]:
    """Start one behave process over `units`; `env` entries are merged over the environment it gets (None drops one)."""
    worker_dir = out_dir / f"worker-{index}"
    worker_dir.mkdir()
    log = (out_dir / f"worker-{index}.log").open("wb")
    selectors = [f"{FEATURES / name}:{line}" for name, line, _ in units]
    cmd = [
        sys.executable,
        "-m",
        "behave",
        "-f",
        "progress",
        "--junit",
        "--junit-directory",
        str(worker_dir),
        "--no-color",
        *extra,
        *selectors,
    ]
    # Each `ails` the scenarios run gets its share of the cores, so concurrent processes do not oversubscribe them.
    merged = {**os.environ, "BEHAVE_ENCODE_WORKERS": str(max(1, (os.cpu_count() or 2) // WORKERS)), **(env or {})}
    run_env = {key: value for key, value in merged.items() if value is not None}
    # Its own session: `stop_group` stops the process and everything it started at once.
    return subprocess.Popen(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, env=run_env, start_new_session=True)


def exit_on_sigterm(signum: int, _frame: object) -> None:
    """Turn the SIGTERM an outer runner sends on its time limit into an exit, so `stopped_on_exit` stops the
    processes."""
    raise SystemExit(128 + signum)


@contextlib.contextmanager
def stopped_on_exit(
    procs: Sequence[subprocess.Popen[bytes] | subprocess.Popen[str]], grace: float = 10.0
) -> Iterator[None]:
    """Stop every process in `procs` and everything it started (`stop_group`) when the block exits, however it exits.

    `procs` may grow inside the block. In the main thread with SIGTERM at its default action, a SIGTERM raises
    `SystemExit` (`exit_on_sigterm`) for the duration of the block, so a run stopped from outside still stops its
    processes; a SIGTERM handler already installed is kept.
    """
    swap = threading.current_thread() is threading.main_thread() and (
        signal.getsignal(signal.SIGTERM) == signal.SIG_DFL
    )
    if swap:
        signal.signal(signal.SIGTERM, exit_on_sigterm)
    try:
        yield
    finally:
        stop_group(*procs, grace=grace)
        if swap:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)


def stop_group(*procs: subprocess.Popen[bytes] | subprocess.Popen[str], grace: float = 10.0) -> None:
    """Stop every process and everything it started: SIGTERM each process group, SIGKILL what outlasts `grace`.

    A process started with `start_new_session=True` leads its own group; a group already gone is skipped.
    """
    if not hasattr(os, "killpg"):  # no process groups (Windows): stop the processes alone
        for proc in procs:
            proc.kill()
            proc.communicate()
        return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for proc in procs:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, sig)
        if sig == signal.SIGTERM:
            deadline = time.monotonic() + grace
            for proc in procs:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=max(0.0, deadline - time.monotonic()))
    for proc in procs:
        proc.communicate()


def stem_of(report: Path) -> str:
    """Feature stem of a JUnit report, whether it is a plain `TESTS-<stem>.xml` or a kept per-process piece."""
    name = report.stem.removeprefix("TESTS-")
    return name.split("-", 2)[2] if name.startswith("worker-") else name


def read_cases(reports: list[Path]) -> dict[tuple[str, str], tuple[float, str]]:
    """(feature stem, scenario name) -> (seconds, status), one entry per scenario across every report.

    A process that ran one slice of a feature still lists the rest as skipped; the entry from the
    process that ran the scenario wins.
    """
    cases: dict[tuple[str, str], tuple[float, str]] = {}
    for report in reports:
        try:
            root = ET.parse(report).getroot()
        except ET.ParseError:
            continue
        for case in root.iter("testcase"):
            status = case.get("status", "")
            key = (stem_of(report), case.get("name", ""))
            if key not in cases or status != "skipped":
                cases[key] = (float(case.get("time", 0)), status)
    return cases


def collect(out_dir: Path, units: list[Unit]) -> tuple[list[tuple[str, str, float, int]], list[tuple[float, str, str]]]:
    """Per-feature (stem, status, seconds, scenarios) and every scenario's (seconds, feature, name).

    Only the scenarios in `units` count: a process lists the rest of its features as skipped.
    """
    selected = {(Path(name).stem, scenario) for name, _, scenario in units}
    cases = {k: v for k, v in read_cases(sorted(out_dir.glob("worker-*/TESTS-*.xml"))).items() if k in selected}
    merged: dict[str, tuple[str, float, int]] = {}
    for (stem, _), (seconds, status) in cases.items():
        bad, total, count = merged.get(stem, ("ok", 0.0, 0))
        merged[stem] = ("FAIL" if bad == "FAIL" or status in ("failed", "error") else "ok", total + seconds, count + 1)
    rows = [(stem, bad, total, count) for stem, (bad, total, count) in merged.items()]
    return rows, [(seconds, stem, name) for (stem, name), (seconds, _) in cases.items()]


def feature_arg(arg: str) -> tuple[Path, int | None] | None:
    """The existing feature file and the scenario line (None: the whole file) a `<path>.feature[:<line>]` names."""
    name, sep, tail = arg.rpartition(":")
    path_text, line = (name, int(tail)) if sep and tail.isdigit() else (arg, None)
    if not path_text.endswith(".feature"):
        return None
    found = next((p for p in (Path(path_text), ROOT / path_text) if p.is_file()), None)
    return None if found is None else (found.resolve(), line)


def split_args(args: list[str]) -> tuple[list[Path], dict[Path, frozenset[int]], list[str]]:
    """Split argv into the feature files it names, the scenario lines picked in some, and the extra behave args.

    A feature named without a line runs whole and carries no entry in the lines.
    """
    whole: set[Path] = set()
    picked: dict[Path, set[int]] = {}
    extra: list[str] = []
    for arg in args:
        named = feature_arg(arg)
        if named is None:
            extra.append(arg)
            continue
        path, line = named
        if path.parent != FEATURES:
            raise SystemExit(f"{arg}: feature files must live in {FEATURES}")
        if line is None:
            whole.add(path)
            continue
        picked.setdefault(path, set()).add(line)
    lines = {path: frozenset(found) for path, found in picked.items() if path not in whole}
    return sorted(whole | set(picked)), lines, extra


def hold_performance() -> None:
    """Re-run this script under the `performance` power profile when `powerprofilesctl` offers one.

    A laptop on its balanced profile caps the clock under multi-core load, which more than doubles the suite's
    wall time. `powerprofilesctl launch` holds the profile only while this run lives and restores the previous one
    when it ends. `BEHAVE_POWER=keep` leaves the profile alone.
    """
    if os.environ.get("BEHAVE_POWER") == "keep" or os.environ.get("BEHAVE_POWER_HELD"):
        return
    tool = shutil.which("powerprofilesctl")
    if tool is None:
        return
    listed = subprocess.run([tool, "list"], capture_output=True, text=True, check=False)
    if listed.returncode != 0 or "performance:" not in listed.stdout:
        return
    print("holding the performance power profile while the suite runs (BEHAVE_POWER=keep to skip)", flush=True)
    cmd = [tool, "launch", "-p", "performance", "-r", "behave suite", "--", sys.executable, __file__, *sys.argv[1:]]
    os.execvpe(tool, cmd, {**os.environ, "BEHAVE_POWER_HELD": "1"})


def main() -> int:
    hold_performance()
    chosen, lines, extra = split_args(sys.argv[1:])
    units = scenario_units(chosen or sorted(FEATURES.glob("*.feature")), lines)
    times = previous_times()
    work_dir = JUNIT.parent / "behave-junit-run"
    shutil.rmtree(work_dir, ignore_errors=True)
    work_dir.mkdir(parents=True)
    start = time.monotonic()
    buckets = balance(units, times, WORKERS)
    procs: list[subprocess.Popen[bytes]] = []
    with stopped_on_exit(procs):
        for i, files in enumerate(buckets):
            procs.append(run_bucket(i, files, extra, work_dir))
        codes = [p.wait() for p in procs]
    wall = time.monotonic() - start
    rows, scenarios = collect(work_dir, units)
    JUNIT.mkdir(parents=True, exist_ok=True)
    whole = {p.stem for p in chosen if p not in lines}
    for stale in JUNIT.glob("*"):
        # A subset run keeps the stored times of the features it did not run, and of the scenarios it did
        # not run in a feature it ran in part (the new pieces replace only the files they share a name with).
        if not chosen or stem_of(stale) in whole:
            stale.unlink()
    for report in work_dir.glob("worker-*/TESTS-*.xml"):
        # A feature split over processes keeps one report per piece; the next run reads every scenario time
        # from them all.
        report.replace(JUNIT / f"TESTS-{report.parent.name}-{report.stem.removeprefix('TESTS-')}.xml")
    for i, code in enumerate(codes):
        if code:
            log = work_dir / f"worker-{i}.log"
            print(f"--- worker {i} failed (exit {code}); tail of {log} ---")
            print("\n".join(log.read_text(errors="replace").splitlines()[-40:]))
    print(f"\n{'feature':<22}{'status':<8}{'seconds':>8}{'scenarios':>11}")
    for stem, status, seconds, count in sorted(rows, key=lambda r: -r[2]):
        print(f"{stem:<22}{status:<8}{seconds:>8.1f}{count:>11}")
    print("\nslowest scenarios:")
    for seconds, stem, name in sorted(scenarios, reverse=True)[:10]:
        print(f"  {seconds:6.1f}s  {stem}: {name}")
    print(f"\n{len(scenarios)} scenarios in {len(rows)} features, {len(buckets)} processes, wall {wall:.1f}s")
    return 1 if any(codes) else 0


if __name__ == "__main__":
    raise SystemExit(main())
