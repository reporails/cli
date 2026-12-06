#!/usr/bin/env python3
"""Label every test `proven` or `unproven` by the mutants it kills, per module and tier.

    uv run python scripts/proof_report.py run --modules <a.py,b.py|guarantees> --max-mutants N \\
        --test-map <pytest map> --scenario-map <behave map> --out tests/proof/report.json \\
        [--tiers unit,integration,behave] [--log <file>] [--resume] [--timeout S] \\
        [--confirm-kills N] [--max-covering K] [--behave-tags <expr>] [--baseline-cache <file>] \\
        [--mutants-from <keys.json>] [--exclude-tests <ids.txt>]
    uv run python scripts/proof_report.py report --in <lane report.json ...> --out tests/proof/report.json \\
        [--live <node ids.txt>] [--live-behave <dry-run.json> --probe-tree REV [--tree <input>=REV ...]]
    uv run python scripts/proof_report.py render --in tests/proof/report.json --out tests/proof/summary.md
    uv run python scripts/proof_report.py lookup --map <map.json> --module <rel path> --line N

A test counts as proven only with a recorded kill of a mutant planted in the code it guards. For each
module (a path under `src/reporails_cli/`, a folder there standing for every module under it, or
`guarantees` for every module `tests/proof/guarantees.yml` names) the run samples `--max-mutants` sites
evenly within each operator class (`mutation_probe.py`'s classes, split across them in turn), then per
mutant runs the tests that execute the mutated statement:

  unit / integration  the pytest node ids of the map built by `scripts/test_coverage_map.py build`
                      (a `tests/unit/` id is unit, any other is integration); no `-x`, failing ids
                      read from `-rfE`
  behave              the `feature:line` scenarios of the map built by `scripts/scenario_coverage.py
                      build`, run with `--format plain`, failing scenarios read from its summary

Each covering set is run green on the unmutated source first. A test that is red there is dropped from
the module's covering sets and listed under `baseline_red` (a finding of its own); the module is skipped,
loudly, only when a tier's whole covering set is red. `--baseline-cache FILE` keeps each test's unmutated
verdict (pass or fail) keyed by the git trees of `src/` and `tests/` plus the uncommitted diff over them, so
separate runs over other modules run only the tests not yet judged; a different code state starts a fresh
cache, and a whole-run timeout or error is never cached. The module is restored after every mutant and on
exit or signal. A mutant killed by a timeout is counted as killed but credits no test, since no test
failed by name; each tier of a mutant record keeps the ids it ran (`ran_ids`).

`--confirm-kills N` (default 2): a test is credited with a kill only when it also fails on N re-runs of
the mutant and passes on the unmutated source; a failure that does not confirm is a `flaky` test-mutant
pair, not a kill. `--max-covering K` (default 12): a tier with more than K covering tests runs K of them,
picked evenly; a kill under the cap is a kill, a survival under it is reported `survived (capped)`, and
the tests left unrun are labelled `unproven: not run (capped)`, never `unproven`.

The report (`--out`, rewritten after every module so `--resume` skips the finished ones) holds
`modules` (per module: per-tier kill rate over the one sample, survivors overall and per tier, baseline-red
tests, every mutant record) and `tests` (every collected pytest node id and behave scenario: `proven` with
the mutants it killed, `unproven` when a mutant reached it and it killed none, else `unproven: baseline
red`, `unproven: not run (capped)` or `unproven: not reached` when it covers no sampled mutant's statement).
The label comes from the kill list alone. `summary.md` beside it renders the report.

`report` merges the outputs of several runs (lanes) into one report and its `summary.md`. A module two lanes
probed is one record over the union of their mutants: a mutant is killed on a tier when any lane's run killed
it there, each tier's rate and the overall rate are read again from the merged mutants, and the module is
marked as measured without the model when any lane was. One stderr line per module and tier more than one lane
measured names the lanes and the merged killed of planted. `--live FILE` (`pytest --collect-only -q` output)
keeps only the listed pytest ids and the behave scenarios; a listed id no lane names is `unproven: not
reached`. `--live-behave FILE` (the JSON of `behave --dry-run --no-summary --format json -o FILE tests/behave`
on this tree) moves each recorded behave id (`feature:line`) onto the live scenario it names: the id is read at
the git tree its lane ran on (`--probe-tree REV` for every input, `--tree INPUT=REV` for one) as the feature
path, the scenario name and, for an outline, the examples row's cell values, and takes the line that scenario
has now, in the test entries and in every mutant's killers alike; two ids landing on one scenario merge as two
lanes do. A recorded scenario the live collection lacks is dropped (one stderr line names it), a live scenario no
lane names is `unproven: not reached`, and an id that is no scenario or examples row at its tree, a tree git
cannot resolve, or an input with behave ids and no tree stops the merge.

`--mutants-from FILE` replays a recorded sample: FILE maps a module to the `key` of each mutant record
(`{"line", "col", "operator", "replacement"}`), and the module plans exactly those mutants instead of
sampling; a key matching no site of the current source stops the run before any mutation, naming it.
`--exclude-tests FILE` (one pytest node id or behave `feature:line` per line) drops those ids, and any
covering id the collected tree no longer holds (logged), from every covering set and the baseline.

The probe mutates files in place and `ails` is an editable install of the tree it runs from, so the
tool refuses to run in the main working tree: run it from a dedicated worktree.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any, NamedTuple

SRC_PREFIX = "src/reporails_cli"
TIERS = ("unit", "integration", "behave")
_PYTEST_TIERS = ("unit", "integration")
_DEFAULT_GUARANTEES = Path("tests/proof/guarantees.yml")
_MUTANT_TIMEOUT_S = 300
_BASELINE_TIMEOUT_S = 1800
_TEST_TIMEOUT_S = 60
_STOP_GRACE_S = 5
_KILLED = ("caught", "hang")
# the tier verdicts whose run gave every test it was handed an outcome; an `error` or `hang` run measured none
MEASURED_VERDICTS = ("caught", "survived", "flaky")
_MODEL_FILE = Path("src/reporails_cli/bundled/models/fingerprint.json")
_FAIL_LINE = re.compile(r"^(?:FAILED|ERROR) (.+)$", re.MULTILINE)
_BEHAVE_FAIL_HEADER = re.compile(r"^(?:Failing|Errored) scenarios:$", re.MULTILINE)
_BEHAVE_FAIL_LINE = re.compile(r"^\s+(\S+\.feature:\d+)\s")
_NOT_REACHED = "unproven: not reached"
_BASELINE_RED = "unproven: baseline red"
_CAPPED_OUT = "unproven: not run (capped)"
_LABELS = ("proven", "unproven", _NOT_REACHED, _BASELINE_RED, _CAPPED_OUT)
_MAX_COVERING = 12
_CONFIRM_KILLS = 2
_ORIGINAL_CAP = 80
_SURVIVORS_SHOWN = 8
_Rec = dict[str, Any]  # a record of the report: a module, a mutant, a tier outcome


def _load_sibling(name: str) -> ModuleType:
    """A script that sits beside this one, loaded by path (the scripts folder is not a package)."""
    loaded = sys.modules.get(name)
    if loaded is not None:
        return loaded
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().with_name(f"{name}.py"))
    if spec is None or spec.loader is None:
        raise ImportError(name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


probe = _load_sibling("mutation_probe")


# --- refusals ---------------------------------------------------------------------------------


def main_tree_error(cwd: Path) -> str | None:
    """A refusal message when `cwd` sits in a repository's main working tree, else None (a linked
    worktree, or no repository)."""
    cmd = ["git", "-C", str(cwd), "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-dir"]
    proc = subprocess.run([*cmd, "--git-common-dir"], capture_output=True, text=True, check=False)
    lines = proc.stdout.splitlines()
    if proc.returncode != 0 or len(lines) != 3:
        return None
    top, git_dir, common = lines
    if Path(git_dir).resolve() == Path(common).resolve():
        return (
            f"refusing to run in the main working tree ({top}): the probe mutates source in place and "
            "`ails` is an editable install of the tree it runs from; run from a dedicated git worktree"
        )
    return None


def _expand(name: str) -> list[str]:
    """`name`, or the `.py` modules under it (recursively, sorted, `__init__.py` left out) when it is a
    folder under `SRC_PREFIX` (a folder with none stays as named, so it is refused as unknown)."""
    folder = Path(SRC_PREFIX) / name
    if not folder.is_dir():
        return [name]
    found = sorted(p.relative_to(SRC_PREFIX).as_posix() for p in folder.rglob("*.py") if p.name != "__init__.py")
    return found or [name]


def resolve_modules(spec: str, guarantees: Path) -> tuple[list[str], str | None]:
    """The module paths (relative to `src/reporails_cli/`) `spec` names, a folder standing for every module
    under it, or a refusal message."""
    if spec == "guarantees":
        if not guarantees.is_file():
            return [], f"guarantees file {guarantees} does not exist"
        import yaml

        doc = yaml.safe_load(guarantees.read_text(encoding="utf-8")) or {}
        names = [m for g in doc.get("guarantees", []) for m in g.get("modules", [])]
    else:
        names = [m.strip() for m in spec.split(",") if m.strip()]
    expanded = [m for n in names for m in _expand(n.removeprefix(f"{SRC_PREFIX}/").rstrip("/"))]
    modules = list(dict.fromkeys(expanded))
    if not modules:
        return [], "no modules named"
    missing = [m for m in modules if not (Path(SRC_PREFIX) / m).is_file()]
    if missing:
        return [], f"unknown module path (not under {SRC_PREFIX}/): {', '.join(missing)}"
    return modules, None


# --- the mutation machinery (`restored`, `apply_site`, the sites and `confirm_kills` come from the probe) ---


def sample_sites(sites: list[Any], cap: int) -> list[Any]:
    """`cap` sites spread over every operator class in turn, each class sampled evenly across the file."""
    if cap <= 0:
        return []
    by_class: dict[str, list[Any]] = {}
    for site in sites:
        by_class.setdefault(site.operator, []).append(site)
    quota = dict.fromkeys(by_class, 0)
    remaining = cap
    while remaining > 0 and any(quota[c] < len(by_class[c]) for c in by_class):
        for name, members in by_class.items():
            if remaining > 0 and quota[name] < len(members):
                quota[name] += 1
                remaining -= 1
    chosen = [s for name, members in by_class.items() for s in probe._sample(members, quota[name])]
    return sorted(chosen, key=lambda s: (s.row, s.col, s.operator, s.new))


def site_key(site: Any) -> dict[str, Any]:
    """The identity of a planted mutant inside its module, as its record carries it."""
    return {
        "line": site.row,
        "col": site.col,
        "operator": site.operator,
        "replacement": site.new.strip()[:_ORIGINAL_CAP],
    }


def _key_tuple(key: dict[str, Any]) -> tuple[Any, ...]:
    return (key.get("line"), key.get("col"), key.get("operator"), key.get("replacement"))


def select_sites(sites: list[Any], keys: list[dict[str, Any]]) -> tuple[list[Any], list[dict[str, Any]]]:
    """`(the sites matching `keys`, in sample order; the keys no site matches)`."""
    wanted = {_key_tuple(k) for k in keys}
    chosen = [s for s in sites if _key_tuple(site_key(s)) in wanted]
    found = {_key_tuple(site_key(s)) for s in chosen}
    return (
        sorted(chosen, key=lambda s: (s.row, s.col, s.operator, s.new)),
        [k for k in keys if _key_tuple(k) not in found],
    )


def load_mutant_keys(path: Path, modules: list[str]) -> tuple[dict[str, list[dict[str, Any]]], str | None]:
    """The `{module: [key]}` mapping in `path`, or a refusal message (unreadable, or a module without keys)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {}, f"cannot read --mutants-from {path}: {exc}"
    if not isinstance(data, dict) or not all(
        isinstance(v, list) and all(isinstance(k, dict) for k in v) for v in data.values()
    ):
        return {}, f"--mutants-from {path} must map each module to a list of mutant keys"
    absent = [m for m in modules if m not in data]
    if absent:
        return {}, f"--mutants-from {path} has no keys for module(s): {', '.join(absent)}"
    return data, None


def missing_keys(mutants_from: dict[str, list[dict[str, Any]]], modules: list[str]) -> list[str]:
    """`module key` lines for every recorded key no site of that module's current source matches."""
    out: list[str] = []
    for rel in modules:
        source = (Path(SRC_PREFIX) / rel).read_text()
        _, lost = select_sites(probe.mutation_sites(source), mutants_from[rel])
        out += [f"{rel} {json.dumps(k, sort_keys=True)}" for k in lost]
    return out


def read_id_list(path: Path) -> frozenset[str]:
    """The ids in a newline list (blank lines and `#` comments skipped)."""
    lines = (ln.strip() for ln in path.read_text(encoding="utf-8").splitlines())
    return frozenset(ln for ln in lines if ln and not ln.startswith("#"))


# --- running the covering tests ------------------------------------------------------------------


def tier_of(test_id: str) -> str:
    """`unit` for a `tests/unit/` pytest id, `integration` for any other pytest id."""
    return "unit" if test_id.startswith("tests/unit/") else "integration"


def parse_failed_ids(output: str, known: set[str]) -> list[str]:
    """Failing node ids from a `-rfE` summary; a file-level ERROR names every known id in that file."""
    failed: set[str] = set()
    for rest in _FAIL_LINE.findall(output):
        parts = rest.split(" - ")
        name = next((p for p in (" - ".join(parts[: i + 1]) for i in range(len(parts))) if p in known), parts[0])
        if "::" in name or name in known:
            failed.add(name)
        else:
            failed.update(k for k in known if k.startswith(f"{name}::"))
    return sorted(failed)


def parse_failed_scenarios(output: str) -> list[str]:
    """Scenario ids listed under behave's `Failing scenarios:` / `Errored scenarios:` summary."""
    failed: set[str] = set()
    for header in _BEHAVE_FAIL_HEADER.finditer(output):
        for line in output[header.end() :].splitlines()[1:]:
            match = _BEHAVE_FAIL_LINE.match(line)
            if match is None:
                break
            failed.add(match.group(1))
    return sorted(failed)


def _result(verdict: str, failed: list[str], started: float) -> dict[str, Any]:
    return {"verdict": verdict, "failed": failed, "seconds": round(time.monotonic() - started, 2)}


def _stop_group(proc: subprocess.Popen[str]) -> None:
    """Stop the command and everything it started: SIGTERM its process group, SIGKILL what is left."""
    if not hasattr(os, "killpg"):  # no process groups (Windows): stop the command alone
        proc.kill()
        proc.communicate()
        return
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            break
        if sig == signal.SIGTERM:
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=_STOP_GRACE_S)
    proc.communicate()


def _exit_on_sigterm(signum: int, _frame: object) -> None:
    raise SystemExit(128 + signum)  # unwinds through `run_test_command`, which stops the command first


def run_test_command(cmd: list[str], timeout: int, env: dict[str, str]) -> subprocess.CompletedProcess[str] | None:
    """Run `cmd` in its own process group; its result, or None when it ran past `timeout` seconds.

    The command never outlives the call: on a timeout, an exception or a stop of this process (SIGTERM,
    SIGINT) its whole process group is stopped, children and grandchildren included.
    """
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, start_new_session=True
    )  # fmt: skip
    # a default SIGTERM would end this process without unwinding; a handler already installed is kept
    swap = threading.current_thread() is threading.main_thread() and (
        signal.getsignal(signal.SIGTERM) == signal.SIG_DFL
    )
    if swap:
        signal.signal(signal.SIGTERM, _exit_on_sigterm)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _stop_group(proc)
        return None
    except BaseException:
        _stop_group(proc)
        raise
    finally:
        if swap:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


def run_pytest(ids: list[str], timeout: int, test_timeout: int) -> dict[str, Any]:
    """Run `ids` once; `caught` (with the failing ids), `survived`, `hang` or `error`."""
    started = time.monotonic()
    cmd = [*probe._pytest_cmd(), *ids, "-q", "-rfE", "--no-header", "-p", "no:cacheprovider", "-p", "no:randomly"]
    if test_timeout > 0:
        cmd.append(f"--timeout={test_timeout}")
    proc = run_test_command(cmd, timeout, {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    if proc is None:
        return _result("hang", [], started)
    if proc.returncode == 0:
        return _result("survived", [], started)
    failed = parse_failed_ids(proc.stdout, set(ids))
    if proc.returncode in probe._PYTEST_INVOCATION_BROKEN or not failed:
        return _result("error", [], started)
    return _result("caught", failed, started)


def run_behave(ids: list[str], timeout: int, tags: str | None = None) -> dict[str, Any]:
    """Run the scenarios `ids` once under `--format plain`; verdicts as `run_pytest`."""
    started = time.monotonic()
    bin_dir = Path(sys.executable).parent
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env.pop("VIRTUAL_ENV", None)
    cmd = [str(bin_dir / "behave"), "--format", "plain", "--no-color", *([f"--tags={tags}"] if tags else []), *ids]
    proc = run_test_command(cmd, timeout, env)
    if proc is None:
        return _result("hang", [], started)
    if proc.returncode == 0:
        return _result("survived", [], started)
    failed = parse_failed_scenarios(proc.stdout)
    return _result("caught", failed, started) if failed else _result("error", [], started)


class Settings:
    """What one `run` was asked to do, shared by every module."""

    def __init__(
        self,
        tiers: tuple[str, ...],
        max_mutants: int,
        timeout: int,
        baseline_timeout: int,
        test_timeout: int,
        log: Callable[[str], None],
        confirm_kills: int = _CONFIRM_KILLS,
        max_covering: int = _MAX_COVERING,
        behave_tags: str | None = None,
        baseline_cache: Path | None = None,
        fingerprint: str = "",
        mutants_from: dict[str, list[dict[str, Any]]] | None = None,
        exclude: frozenset[str] = frozenset(),
        known: frozenset[str] | None = None,
    ) -> None:
        self.mutants_from = mutants_from
        self.exclude = exclude
        self.known = known
        self.baseline_cache = baseline_cache
        self.fingerprint = fingerprint
        self.tiers = tiers
        self.max_mutants = max_mutants
        self.timeout = timeout
        self.baseline_timeout = baseline_timeout
        self.test_timeout = test_timeout
        self.log = log
        self.confirm_kills = confirm_kills
        self.max_covering = max_covering
        self.behave_tags = behave_tags


def run_tier(tier: str, ids: list[str], settings: Settings, timeout: int) -> dict[str, Any]:
    if tier == "behave":
        return run_behave(ids, timeout, settings.behave_tags)
    return run_pytest(ids, timeout, settings.test_timeout)


def tier_ids(tier: str, cover: dict[str, dict[str, list[str]]], lines: range) -> list[str]:
    """The ids of `tier` that execute any of `lines` (the map `cover` is `{line: [ids]}` per kind)."""
    kind = "behave" if tier == "behave" else "pytest"
    ids = probe._scenarios_for(cover.get(kind, {}), lines)
    return ids if tier == "behave" else [i for i in ids if tier_of(i) == tier]


# --- one module --------------------------------------------------------------------------------


def _tier_cover_ids(tier: str, cover: dict[str, dict[str, list[str]]]) -> list[str]:
    """Every id of `tier` the module's map lists, sorted."""
    per_line = cover.get("behave" if tier == "behave" else "pytest", {})
    return sorted({i for ids in per_line.values() for i in ids if tier == "behave" or tier_of(i) == tier})


def _drop_ids(cover: dict[str, dict[str, list[str]]], tier: str, dropped: set[str]) -> None:
    kind = "behave" if tier == "behave" else "pytest"
    cover[kind] = {line: [i for i in ids if i not in dropped] for line, ids in cover.get(kind, {}).items()}


def _prune_cover(cover: dict[str, dict[str, list[str]]], settings: Settings, rel: str) -> None:
    """Drop the excluded ids, and the ids the collected tree no longer holds, from every covering set."""
    if not settings.exclude and settings.known is None:
        return
    gone: set[str] = set()
    for kind, per_line in cover.items():
        for ids in per_line.values():
            gone.update(
                i for i in ids if i in settings.exclude or (settings.known is not None and i not in settings.known)
            )
        cover[kind] = {line: [i for i in ids if i not in gone] for line, ids in per_line.items()}
    if gone:
        settings.log(f"{rel} dropped {len(gone)} excluded or no longer collected id(s): " + ", ".join(sorted(gone)[:5]))


def code_fingerprint() -> str:
    """The state of the code under test: the git ids of `src/`, `tests/`, `framework/`, `pyproject.toml` and
    `uv.lock` at HEAD, a hash of the uncommitted diff over them, and a hash of the untracked files under
    them (a change under `scripts/` leaves it as is)."""

    def git(*args: str, check: bool = True) -> str:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=check).stdout

    watched = ("src", "tests", "framework", "pyproject.toml", "uv.lock")
    ids = [git("rev-parse", "--verify", "-q", f"HEAD:{w}", check=False).strip() for w in watched]
    diff = hashlib.sha256(git("diff", "HEAD", "--", *watched).encode()).hexdigest()
    untracked = hashlib.sha256()
    for name in sorted(git("ls-files", "-o", "--exclude-standard", "--", *watched).splitlines()):
        untracked.update(name.encode() + b"\0")
        with contextlib.suppress(OSError):
            untracked.update(Path(name).read_bytes())
    return "+".join([*ids, diff, untracked.hexdigest()])


def _read_verdicts(settings: Settings) -> dict[str, dict[str, str]]:
    """The cached `{tier: {test id: pass|fail}}` when the cache file holds this code state, else empty."""
    path = settings.baseline_cache
    if path is None or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or data.get("fingerprint") != settings.fingerprint:
        return {}
    verdicts = data.get("verdicts")
    return verdicts if isinstance(verdicts, dict) else {}


def _write_verdicts(settings: Settings, verdicts: dict[str, dict[str, str]]) -> None:
    """Write the cache atomically (temp file + rename) so a killed run keeps what finished."""
    path = settings.baseline_cache
    if path is None:
        return
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"fingerprint": settings.fingerprint, "verdicts": verdicts}, sort_keys=True), "utf-8")
    tmp.replace(path)


def _tier_baseline(
    tier: str, ids: list[str], settings: Settings
) -> tuple[list[str] | None, dict[str, Any] | None, bool]:
    """`(failed, result, ran)` for `ids` on the unmutated source: `failed` the red ids (cached or new), or
    `None` when a run gave no per-test verdict; `result` the last run's result, `ran` whether one happened."""
    if settings.baseline_cache is None:
        whole = run_tier(tier, ids, settings, settings.baseline_timeout)
        unnamed = whole["verdict"] != "survived" and not whole["failed"]
        return (None if unnamed else whole["failed"]), whole, True
    verdicts = _read_verdicts(settings)
    known = verdicts.setdefault(tier, {})
    todo = [i for i in ids if i not in known]
    result: dict[str, Any] | None = None
    if todo:
        result = run_tier(tier, todo, settings, settings.baseline_timeout)
        if result["verdict"] != "survived" and not result["failed"]:
            return None, result, True
        for test_id in todo:
            known[test_id] = "fail" if test_id in result["failed"] else "pass"
        _write_verdicts(settings, verdicts)
    return [i for i in ids if known[i] == "fail"], result, result is not None


def baseline_check(
    tiers: tuple[str, ...], cover: dict[str, dict[str, list[str]]], settings: Settings
) -> tuple[dict[str, list[str]], str | None]:
    """Run each tier's covering set on the unmutated source: (red tests dropped from `cover`, skip reason).

    A red test is dropped and listed; the module is skipped only when a tier's whole covering set is red,
    or a red run names no failing test, or the set is still red once the named ones are dropped. With a
    `baseline_cache`, a test already judged on this code state is not run again, and its cached verdict counts.
    """
    red: dict[str, list[str]] = {}
    for tier in tiers:
        ids = _tier_cover_ids(tier, cover)
        if not ids:
            continue
        failed, result, ran = _tier_baseline(tier, ids, settings)
        if failed is None:
            verdict = result["verdict"] if result else "error"
            return red, f"{tier} baseline {verdict} on the unmutated source ({len(ids)} tests)"
        if not failed:
            continue
        if set(failed) >= set(ids):
            return red, f"{tier} baseline: the whole covering set ({len(ids)} tests) is red: {', '.join(failed[:5])}"
        red[tier] = failed
        _drop_ids(cover, tier, set(failed))
        if not ran:
            continue
        again = run_tier(tier, _tier_cover_ids(tier, cover), settings, settings.baseline_timeout)
        if again["verdict"] != "survived":
            return (
                red,
                f"{tier} baseline still red after dropping {len(failed)} red test(s): {', '.join(again['failed'][:5])}",
            )
    return red, None


def pick_covering(ids: list[str], limit: int) -> list[str]:
    """`limit` of the sorted `ids`, picked evenly and deterministically (all of them when `limit` is 0 or enough)."""
    if limit <= 0 or len(ids) <= limit:
        return ids
    return sorted(probe._sample(ids, limit))


def covering_pick(tier: str, cover: dict[str, dict[str, list[str]]], lines: range, limit: int) -> list[str]:
    """The ids of `tier` a mutant on `lines` runs: the capped even pick of the ids `cover` lists for them."""
    return pick_covering(tier_ids(tier, cover, lines), limit)


def baseline_cover(
    cover: dict[str, dict[str, list[str]]], original: str, sites: list[Any], settings: Settings
) -> dict[str, dict[str, list[str]]]:
    """A copy of `cover` holding only the ids the sampled `sites` will run (their capped picks, every tier)."""
    keep: set[str] = set()
    for site in sites:
        lines = probe._statement_lines(original, site.row)
        for tier in settings.tiers:
            keep.update(covering_pick(tier, cover, lines, settings.max_covering))
    return {
        kind: {line: [i for i in ids if i in keep] for line, ids in per_line.items()}
        for kind, per_line in cover.items()
    }


def _combine(tiers: dict[str, dict[str, Any]]) -> str:
    verdicts = [t["verdict"] for t in tiers.values()]
    for verdict in ("caught", "hang", "flaky", "error"):
        if verdict in verdicts:
            return verdict
    return "survived"


def run_confirmed(
    tier: str, ids: list[str], settings: Settings, path: Path, original: str, mutant: str
) -> dict[str, Any]:
    """Run `ids` on the planted mutant; a failure is kept only when `confirm_kills` re-runs fail it too and
    the unmutated source passes it. Result: `verdict` (`caught` | `flaky` | as `run_tier`), `failed`
    (the confirmed failures), `flaky` (the failures that did not confirm), `seconds`.
    """
    started = time.monotonic()
    result = run_tier(tier, ids, settings, settings.timeout)
    flaky: list[str] = []
    if result["verdict"] == "caught" and settings.confirm_kills > 0:

        def rerun_mutant() -> set[str]:
            return set(run_tier(tier, ids, settings, settings.timeout)["failed"])

        def rerun_unmutated() -> set[str]:
            path.write_text(original)
            try:
                return set(run_tier(tier, ids, settings, settings.timeout)["failed"])
            finally:
                path.write_text(mutant)

        confirmed, unconfirmed = probe.confirm_kills(
            set(result["failed"]), rerun_mutant, rerun_unmutated, settings.confirm_kills
        )
        result = {**result, "failed": sorted(confirmed), "verdict": "caught" if confirmed else "flaky"}
        flaky = sorted(unconfirmed)
    return {**result, "flaky": flaky, "seconds": round(time.monotonic() - started, 2)}


def probe_mutant(
    site: Any,
    original: str,
    cover: dict[str, dict[str, list[str]]],
    rel: str,
    settings: Settings,
    full: dict[str, dict[str, list[str]]] | None = None,
) -> dict[str, Any]:
    """Plant `site`, run the baselined covering tests (`cover`) per tier, restore. The mutant record.

    `full` is the module's whole covering set, which the record's `covering` counts; it defaults to `cover`.
    """
    full = cover if full is None else full
    lines = probe._statement_lines(original, site.row)
    record: dict[str, Any] = {
        "module": rel,
        "line": site.row,
        "col": site.col,
        "operator": site.operator,
        "original": site.old[:_ORIGINAL_CAP],
        "replacement": site.new.strip()[:_ORIGINAL_CAP],
        "key": site_key(site),
        "killed_by": {t: [] for t in settings.tiers},
        "flaky_by": {t: [] for t in settings.tiers},
        "tiers": {},
    }
    path = Path(SRC_PREFIX) / rel
    mutant = probe.apply_site(original, site)
    try:
        compile(mutant, str(path), "exec")
    except SyntaxError:
        return {**record, "verdict": "invalid"}
    every = {t: tier_ids(t, full, lines) for t in settings.tiers}
    ran = {t: covering_pick(t, cover, lines, settings.max_covering) for t in settings.tiers}
    path.write_text(mutant)
    try:
        for tier, ids in ran.items():
            if not ids:
                record["tiers"][tier] = {"verdict": "uncovered", "covering": 0, "ran": 0, "capped": False, "seconds": 0}
                continue
            result = run_confirmed(tier, ids, settings, path, original, mutant)
            record["killed_by"][tier] = result["failed"]
            record["flaky_by"][tier] = result["flaky"]
            record["tiers"][tier] = {
                "verdict": result["verdict"],
                "covering": len(every[tier]),
                "ran": len(ids),
                "capped": len(ids) < len(every[tier]),
                "seconds": result["seconds"],
                "ran_ids": ids,
            }
    finally:
        path.write_text(original)
    record["covering"] = ran
    record["capped_out"] = {t: sorted(set(every[t]) - set(ran[t])) for t in every}
    record["verdict"] = _combine(record["tiers"])
    record["capped"] = any(t["capped"] for t in record["tiers"].values())
    record["uncovered"] = not any(every.values())
    return record


def killers_by_tier(record: _Rec) -> dict[str, list[str]]:
    """Per tier of a mutant record: the test ids that killed it, read only from a run whose verdict is in
    `MEASURED_VERDICTS` (a run that broke or timed out names no killer)."""
    tiers = record.get("tiers", {})
    return {
        tier: list(ids) if tiers.get(tier, {}).get("verdict") in MEASURED_VERDICTS else []
        for tier, ids in record.get("killed_by", {}).items()
    }


def _planted(mutants: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The mutants that went in and ran: killed or survived (not invalid, uncovered or broken)."""
    return [m for m in mutants if m["verdict"] in (*_KILLED, "survived")]


def same_sample_rate(mutants: list[dict[str, Any]], tier: str, sample_tier: str = "behave") -> dict[str, int]:
    """`tier`'s killed of planted over only the planted mutants `sample_tier` also ran, so the two tiers' rates
    compare over one sample."""
    shared = [m for m in _planted(mutants) if tier in m["tiers"] and sample_tier in m["tiers"]]
    return {"killed": sum(m["tiers"][tier]["verdict"] in _KILLED for m in shared), "planted": len(shared)}


def kill_rates(mutants: list[dict[str, Any]], tiers: tuple[str, ...]) -> dict[str, dict[str, int]]:
    """Per tier and overall: mutants killed of the mutants planted, over the one sample (a tier counts the
    planted mutants it ran, which is all of them unless the tier ran on a subset).

    `survived_capped` counts the survivors whose covering set was capped, so a reader can see how many of
    them are survivors of a subset only.
    """
    planted = _planted(mutants)
    rates = {
        "any": {
            "killed": sum(m["verdict"] in _KILLED for m in planted),
            "planted": len(planted),
            "survived_capped": sum(m["verdict"] == "survived" and m["capped"] for m in planted),
        }
    }
    for tier in tiers:
        measured = [m for m in planted if tier in m["tiers"]]
        rates[tier] = {
            "killed": sum(m["tiers"][tier]["verdict"] in _KILLED for m in measured),
            "planted": len(measured),
        }
    return rates


def _survivor(m: dict[str, Any], tier_verdict: str | None = None) -> dict[str, Any]:
    out = {k: m[k] for k in ("line", "operator", "original", "replacement", "uncovered", "capped")}
    if tier_verdict is not None:
        out["tier_verdict"] = tier_verdict
    return out


def survivors_by_tier(mutants: list[dict[str, Any]], tiers: tuple[str, ...]) -> dict[str, list[dict[str, Any]]]:
    """Per tier: the planted mutants it did not kill (`survived`, or `uncovered` when it covers no test)."""
    planted = _planted(mutants)
    return {
        t: [
            _survivor(m, m["tiers"][t]["verdict"])
            for m in planted
            if t in m["tiers"] and m["tiers"][t]["verdict"] in ("survived", "uncovered")
        ]
        for t in tiers
    }


def probe_module(
    rel: str, cover: dict[str, dict[str, list[str]]], settings: Settings, tests: dict[str, Any]
) -> dict[str, Any]:
    """Probe one module; the entry for `modules[rel]`. Updates `tests` with reach, kills and flaky pairs."""
    started = time.monotonic()
    path = Path(SRC_PREFIX) / rel
    original = path.read_text()
    _prune_cover(cover, settings, rel)
    every = probe.mutation_sites(original)
    if settings.mutants_from is None:
        sites = sample_sites(every, settings.max_mutants)
    else:
        sites, _ = select_sites(every, settings.mutants_from.get(rel, []))
    baselined = baseline_cover(cover, original, sites, settings)
    red, failure = baseline_check(settings.tiers, baselined, settings)
    for tier, ids in red.items():
        _drop_ids(cover, tier, set(ids))
        for test_id in ids:
            reds = _test_entry(tests, test_id, tier)["baseline_red"]
            if rel not in reds:
                reds.append(rel)
    if red:
        settings.log(f"{rel} baseline_red " + "; ".join(f"{t}={len(ids)}" for t, ids in red.items()))
    if failure is not None:
        print(f"SKIPPED {rel}: {failure}", file=sys.stderr, flush=True)
        settings.log(f"{rel} SKIPPED {failure}")
        return {"status": "skipped", "reason": failure, "baseline_red": red}
    settings.log(f"{rel} sites={len(every)} sampled={len(sites)}")
    mutants: list[dict[str, Any]] = []
    with probe.restored(path, original):
        for i, site in enumerate(sites, 1):
            record = probe_mutant(site, original, baselined, rel, settings, cover)
            mutants.append(record)
            _credit(tests, record)
            detail = " ".join(f"{t}={v['verdict']}/{v['ran']}of{v['covering']}" for t, v in record["tiers"].items())
            shown = (
                f"{record['verdict']} (capped)"
                if record["verdict"] == "survived" and record["capped"]
                else record["verdict"]
            )
            seconds = sum(v["seconds"] for v in record["tiers"].values())
            settings.log(
                f"{rel} mutant {i}/{len(sites)} L{site.row} {site.operator} -> {shown} {detail} {seconds:.0f}s"
            )
    return {
        "status": "probed",
        "sites": len(every),
        "sampled": len(sites),
        "invalid": sum(m["verdict"] == "invalid" for m in mutants),
        "baseline_red": red,
        "kill_rate": kill_rates(mutants, settings.tiers),
        "per_operator": probe._summary(mutants),
        "survivors": [_survivor(m) for m in mutants if m["verdict"] == "survived"],
        "survivors_by_tier": survivors_by_tier(mutants, settings.tiers),
        "mutants": [{k: v for k, v in m.items() if k not in ("covering", "capped_out")} for m in mutants],
        "seconds": round(time.monotonic() - started, 1),
    }


# --- the per-test labels ---------------------------------------------------------------------


def _new_entry(tier: str) -> dict[str, Any]:
    return {"tier": tier, "reached": 0, "kills": [], "flaky": [], "capped_out": 0, "baseline_red": []}


def _test_entry(tests: dict[str, Any], test_id: str, tier: str) -> dict[str, Any]:
    entry = tests.setdefault(test_id, _new_entry(tier))
    for key, empty in _new_entry(tier).items():
        entry.setdefault(key, empty)
    return entry


def _credit(tests: dict[str, Any], record: dict[str, Any]) -> None:
    """Count each test that ran as reached by this mutant, record its kills and flaky pairs, and count the
    tests a cap left unrun."""
    pair = {k: record[k] for k in ("module", "line", "operator", "replacement")}
    for tier, ids in record.get("covering", {}).items():
        killed = set(record["killed_by"].get(tier, []))
        flaky = set(record["flaky_by"].get(tier, []))
        for test_id in ids:
            entry = _test_entry(tests, test_id, tier)
            entry["reached"] += 1
            if test_id in killed:
                entry["kills"].append(pair)
            elif test_id in flaky:
                entry["flaky"].append(pair)
        for test_id in record.get("capped_out", {}).get(tier, []):
            _test_entry(tests, test_id, tier)["capped_out"] += 1


def label_of(entry: dict[str, Any]) -> str:
    """`proven` only from a recorded kill; else `unproven` when a mutant reached it, and otherwise why it
    never ran against one: its module's baseline was red, a cap left it unrun, or no sampled line reaches it."""
    if entry["kills"]:
        return "proven"
    if entry["reached"]:
        return "unproven"
    if entry.get("baseline_red"):
        return _BASELINE_RED
    return _CAPPED_OUT if entry.get("capped_out") else _NOT_REACHED


def label_tests(tests: dict[str, Any], universe: dict[str, str]) -> dict[str, Any]:
    """`tests` extended with every `universe` id (`{id: tier}`) and each entry's label."""
    merged = {tid: dict(entry) for tid, entry in tests.items()}
    for test_id, tier in universe.items():
        merged.setdefault(test_id, _new_entry(tier))
    return {tid: {**entry, "label": label_of(entry)} for tid, entry in sorted(merged.items())}


# --- the maps ---------------------------------------------------------------------------------


class MapError(ValueError):
    """A coverage map whose shape is not `{src relpath: {line: [ids]}}`; the message names the file."""


def read_cover(map_path: Path, keys: list[str] | None = None) -> dict[str, dict[str, list[str]]]:
    """The entries of the map at `map_path` for `keys`, all when `keys` is None (`{src relpath: {line: [ids]}}`).

    A map that is not an object keyed by source file, or an entry that is not a table of id lists, raises `MapError`.
    """
    data = json.loads(map_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise MapError(f"{map_path}: malformed map (expected an object keyed by source file)")
    entries = {k: data.get(k, {}) for k in (data if keys is None else keys)}
    for rel, rows in entries.items():
        if not isinstance(rows, dict):
            raise MapError(f"{map_path}: malformed map ({rel!r} is not a table of lines)")
        if not all(isinstance(ids, list) and all(isinstance(i, str) for i in ids) for ids in rows.values()):
            raise MapError(f"{map_path}: malformed map (a line of {rel!r} does not list test ids)")
    return entries


def pytest_universe(test_map: Path) -> dict[str, str]:
    """Every collected node id (the map's sidecar list), else every id the map names."""
    sidecar = test_map.with_suffix(".tests.json")
    if sidecar.is_file():
        ids = json.loads(sidecar.read_text(encoding="utf-8"))
    else:
        print(f"WARNING no {sidecar.name}: tests reaching no source line are not listed", file=sys.stderr)
        ids = sorted(
            {i for per in json.loads(test_map.read_text(encoding="utf-8")).values() for v in per.values() for i in v}
        )
    return {i: tier_of(i) for i in ids}


def behave_universe() -> dict[str, str]:
    """Every behave scenario of this tree as `feature:line`."""
    return dict.fromkeys(_load_sibling("scenario_coverage").scenario_ids(None), "behave")


# --- rendering --------------------------------------------------------------------------------


def _rate(rate: dict[str, int]) -> str:
    return f"{rate['killed']}/{rate['planted']}" if rate["planted"] else "-"


def _survivor_lines(rel: str, scope: str, shown: list[dict[str, Any]]) -> list[str]:
    if not shown:
        return []
    out = [f"- {rel} ({scope})"]
    for s in shown[:_SURVIVORS_SHOWN]:
        note = " (capped)" if s.get("capped") else ""
        out.append(f"  - L{s['line']} {s['operator']}: `{s['original']}` -> `{s['replacement']}`{note}")
    if len(shown) > _SURVIVORS_SHOWN:
        out.append(f"  - ... and {len(shown) - _SURVIVORS_SHOWN} more")
    return out


def render_summary(report: dict[str, Any]) -> str:
    """The `summary.md` text for `report`."""
    tiers = report.get("tiers", list(TIERS))
    modules = report["modules"]
    out = [
        "# Proof report",
        "",
        f"Generated {report.get('generated', '?')}; tiers {', '.join(tiers)}; "
        f"{report.get('max_mutants', '?')} mutants per module.",
        "",
    ]
    out += ["## Tests", "", "| tier | " + " | ".join(_LABELS) + " |", "|---|" + "---|" * len(_LABELS)]
    for tier in tiers:
        counts = [sum(t["tier"] == tier and t["label"] == lab for t in report["tests"].values()) for lab in _LABELS]
        out.append(f"| {tier} | " + " | ".join(map(str, counts)) + " |")
    out += [
        "",
        "## Modules",
        "",
        "| module | sampled | " + " | ".join(tiers) + " | unit on behave's sample | any |",
        "|---|---|" + "---|" * (len(tiers) + 2),
    ]
    for rel, mod in sorted(modules.items()):
        if mod["status"] != "probed":
            out.append(f"| {rel} | skipped | " + " | ".join("-" for _ in tiers) + " | - | - |")
            continue
        star = "" if mod["model"] else "*"
        rates = " | ".join(_rate(mod["kill_rate"][t]) + star if t in mod["kill_rate"] else "-" for t in tiers)
        same = same_sample_rate(mod.get("mutants", []), "unit")
        same_shown = _rate(same) + star if same["planted"] else "-"
        out.append(f"| {rel} | {mod['sampled']} | {rates} | {same_shown} | {_rate(mod['kill_rate']['any'])}{star} |")
    skipped = {rel: m["reason"] for rel, m in modules.items() if m["status"] != "probed"}
    if skipped:
        out += ["", "## Skipped modules", ""] + [f"- {rel}: {reason}" for rel, reason in sorted(skipped.items())]
    red = {rel: m["baseline_red"] for rel, m in modules.items() if m.get("baseline_red")}
    if red:
        out += ["", "## Baseline-red tests (red on the unmutated source, dropped from the probe)", ""]
        for rel, per_tier in sorted(red.items()):
            out += [f"- {rel}: " + "; ".join(f"{t} {', '.join(ids)}" for t, ids in sorted(per_tier.items()))]
    if any(m["status"] == "probed" and not m["model"] for m in modules.values()):
        out += [
            "",
            "`*` marks a rate measured without the bundled model: model-needing tests skip, so it is a lower bound.",
        ]
    out += ["", "## Survivors", ""]
    for rel, mod in sorted(modules.items()):
        out += _survivor_lines(rel, "all tiers", mod.get("survivors", []))
        for tier, shown in mod.get("survivors_by_tier", {}).items():
            out += _survivor_lines(rel, tier, shown)
    return "\n".join(out) + "\n"


def write_report(out: Path, report: dict[str, Any], universe: dict[str, str]) -> None:
    """Write `report` (labels from `tests` + `universe`) and the summary beside it, atomically."""
    modules = {
        rel: {**mod, "unit_on_behave_sample": same_sample_rate(mod.get("mutants", []), "unit")}
        if mod["status"] == "probed"
        else mod
        for rel, mod in report["modules"].items()
    }
    final = {**report, "modules": modules, "tests": label_tests(report["tests"], universe)}
    text = json.dumps(final, indent=1, sort_keys=True)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(out)
    out.with_name("summary.md").write_text(render_summary(final), encoding="utf-8")


# --- commands -------------------------------------------------------------------------------


def _refuse(message: str) -> int:
    print(f"ERROR: {message}", file=sys.stderr)
    return 2


def _make_log(path: Path | None) -> Callable[[str], None]:
    handle = path.open("a", encoding="utf-8") if path is not None else None

    def log(line: str) -> None:
        stamped = f"{time.strftime('%H:%M:%S')} {line}"
        print(stamped, flush=True)
        if handle is not None:
            handle.write(stamped + "\n")
            handle.flush()

    return log


def _replay_keys(path: Path | None, modules: list[str]) -> tuple[dict[str, list[dict[str, Any]]] | None, str | None]:
    """The recorded keys of `--mutants-from` (None without the flag), or a refusal naming the keys no site matches."""
    if path is None:
        return None, None
    keys, error = load_mutant_keys(path, modules)
    if error is not None:
        return None, error
    lost = missing_keys(keys, modules)
    if lost:
        return None, "recorded mutant keys match no site in the current source:\n  " + "\n  ".join(lost)
    return keys, None


_NO_MODEL = (
    f"the bundled models are absent ({_MODEL_FILE} not found): model-needing tests would skip and record "
    "false survivals; link the models into this worktree, or pass --allow-no-model"
)
_MODULE_KEYS = ("sites", "sampled", "kill_rate", "model")
_TEST_KEYS = ("tier", "label", "kills", "reached")


def schema_error(report: Any, name: str) -> str | None:
    """A refusal naming the first key `report` lacks of the schema `run` and `report` write, else None."""
    if not isinstance(report, dict):
        return f"{name}: not a proof report (top level is not an object)"
    for key in ("modules", "tests"):
        if not isinstance(report.get(key), dict):
            return f"{name}: not a proof report (missing key '{key}')"
    for rel, mod in report["modules"].items():
        if not isinstance(mod, dict) or "status" not in mod:
            return f"{name}: module {rel} lacks key 'status'"
        for key in _MODULE_KEYS if mod["status"] == "probed" else ():
            if key not in mod:
                return f"{name}: module {rel} lacks key '{key}'"
    for test_id, entry in report["tests"].items():
        for key in _TEST_KEYS:
            if not isinstance(entry, dict) or key not in entry:
                return f"{name}: test {test_id} lacks key '{key}'"
    return None


def load_report(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    """The report at `path`, or a refusal (missing file, not JSON, unknown schema)."""
    if not path.is_file():
        return None, f"missing report file: {path}"
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return None, f"{path}: not JSON ({exc})"
    error = schema_error(report, str(path))
    return (None, error) if error else (report, None)


def _measured(mod: _Rec) -> list[str]:
    """The tiers a probed module record measured (its `kill_rate` keys but the overall `any`)."""
    return [t for t in mod["kill_rate"] if t != "any"]


_TIER_RANK = ("caught", "hang", "survived", "uncovered", "flaky", "error")


def _rank(outcome: _Rec) -> int:
    verdict = outcome["verdict"]
    return _TIER_RANK.index(verdict) if verdict in _TIER_RANK else len(_TIER_RANK)


def _merge_mutants(lists: list[list[_Rec]]) -> list[_Rec]:
    """The mutants of several records of one module as one list: a mutant (one `_key_tuple`) keeps, per tier,
    the best outcome any record gave it (a kill over a survival), the union of the killers and flaky ids the
    records name, and its verdict, `capped` and `uncovered` read again from those tiers. A mutant that does not
    compile in any record stays `invalid`."""
    by_id: dict[tuple[object, ...], _Rec] = {}
    for mutants in lists:
        for m in mutants:
            ident = _key_tuple(m)
            if m["verdict"] == "invalid":
                by_id[ident] = dict(m)
                continue
            rec = by_id.setdefault(ident, {**m, "tiers": {}, "killed_by": {}, "flaky_by": {}})
            if rec["verdict"] == "invalid":
                continue
            killers = killers_by_tier(m)
            for tier, outcome in m["tiers"].items():
                if tier not in rec["tiers"] or _rank(outcome) < _rank(rec["tiers"][tier]):
                    rec["tiers"][tier] = outcome
                rec["killed_by"][tier] = sorted({*rec["killed_by"].get(tier, []), *killers.get(tier, [])})
                rec["flaky_by"][tier] = sorted({*rec["flaky_by"].get(tier, []), *m.get("flaky_by", {}).get(tier, [])})
    merged = []
    for rec in by_id.values():
        if rec["verdict"] != "invalid":
            outcomes = rec["tiers"].values()
            rec["verdict"] = _combine(rec["tiers"])
            rec["capped"] = any(t.get("capped", False) for t in outcomes)
            rec["uncovered"] = not any(t.get("covering", 0) for t in outcomes)
        merged.append(rec)
    return merged


def _merge_module(held: _Rec, new: _Rec) -> _Rec:
    """One record of a module two inputs probed: the union of their mutants with each tier's outcomes merged
    per mutant, and the rates, sample, survivors and per-operator tallies read again from that union."""
    mutants = _merge_mutants([held.get("mutants", []), new.get("mutants", [])])
    tiers = tuple(
        sorted({*_measured(held), *_measured(new)}, key=lambda t: TIERS.index(t) if t in TIERS else len(TIERS))
    )
    red = {
        t: sorted({*held.get("baseline_red", {}).get(t, []), *new.get("baseline_red", {}).get(t, [])}) for t in tiers
    }
    return {
        **new,
        "sampled": len(mutants),
        "invalid": sum(m["verdict"] == "invalid" for m in mutants),
        "baseline_red": {t: ids for t, ids in red.items() if ids},
        "kill_rate": kill_rates(mutants, tiers),
        "per_operator": probe._summary(mutants),
        "survivors": [_survivor(m) for m in mutants if m["verdict"] == "survived"],
        "survivors_by_tier": survivors_by_tier(mutants, tiers),
        "mutants": mutants,
        "seconds": round(held.get("seconds", 0) + new.get("seconds", 0), 1),
        "model": bool(held["model"] and new["model"]),
    }


def _fold_modules(reports: list[_Rec], names: list[str]) -> _Rec:
    """The modules of every report as one map: a module two inputs probed is merged per mutant. One stderr line
    per module and tier more than one input measured names the inputs and the merged killed of planted."""
    modules: _Rec = {}
    measured_by: dict[tuple[str, str], list[str]] = {}
    for report, name in zip(reports, names, strict=True):
        for rel, mod in report["modules"].items():
            held = modules.get(rel)
            if mod["status"] != "probed":
                if held is None or held["status"] != "probed":
                    modules[rel] = mod
                continue
            for tier in _measured(mod):
                measured_by.setdefault((rel, tier), []).append(name)
            modules[rel] = mod if held is None or held["status"] != "probed" else _merge_module(held, mod)
    for (rel, tier), inputs in measured_by.items():
        if len(inputs) > 1:
            rate = modules[rel]["kill_rate"][tier]
            print(
                f"module {rel}: tier {tier} is measured by {', '.join(inputs)}; "
                f"merged {rate['killed']}/{rate['planted']} killed",
                file=sys.stderr,
            )
    return modules


def _fold_entry(tests: _Rec, test_id: str, entry: _Rec) -> None:
    """Add `entry` to the entry `tests` holds for `test_id`: reach and caps summed, kills, flaky pairs and red
    baselines unioned."""
    merged = _test_entry(tests, test_id, entry["tier"])
    merged["reached"] += entry["reached"]
    merged["capped_out"] += entry.get("capped_out", 0)
    for key in ("kills", "flaky", "baseline_red"):
        merged[key] += [item for item in entry.get(key, []) if item not in merged[key]]


def merge_reports(reports: list[_Rec], names: list[str] | None = None) -> _Rec:
    """One report from several runs' outputs (`names` label the inputs in the stderr notes). A module several
    inputs probed is one record over the union of their mutants, a mutant killed on a tier when any input's run
    killed it there. Per test the reach and caps are summed across the inputs and the kills, flaky pairs and red
    baselines are unioned, the label read again from the totals."""
    labels = names if names is not None else [f"input {i}" for i in range(1, len(reports) + 1)]
    modules = _fold_modules(reports, labels)
    tests: _Rec = {}
    for report in reports:
        for test_id, entry in report["tests"].items():
            _fold_entry(tests, test_id, entry)
    tiers = sorted({t for r in reports for t in r.get("tiers", TIERS)}, key=TIERS.index)
    most = max((r.get("max_mutants", 0) for r in reports), default=0)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    return {"generated": stamp, "tiers": tiers, "max_mutants": most, "modules": modules, "tests": tests}


def _live_ids(path: Path) -> tuple[frozenset[str] | None, str | None]:
    """The pytest node ids in `path` (the lines of `pytest --collect-only -q` that hold `::`), or a refusal."""
    if not path.is_file():
        return None, f"missing live id file: {path}"
    ids = frozenset(i for i in read_id_list(path) if "::" in i)
    return (ids, None) if ids else (None, f"no pytest node id (a line with '::') in {path}")


# --- behave ids recorded on an older tree, moved onto the live behave collection ----------------------

# a scenario's identity: feature path, scenario name (an outline's own name), the examples row's cell values
# (empty for a plain scenario), and its place among the scenarios of that feature sharing the first three
_Identity = tuple[str, str, tuple[str, ...], int]
_BEHAVE_ID = re.compile(r"^(.+\.feature):(\d+)$")


class UnresolvedError(ValueError):
    """A tree, a tree override, a recorded behave id or a live collection that cannot be read; the message
    names it."""


def _split_behave_id(test_id: str) -> tuple[str, int]:
    match = _BEHAVE_ID.match(test_id)
    if match is None:
        raise UnresolvedError(f"{test_id}: not a behave scenario id (feature:line)")
    return match.group(1), int(match.group(2))


def scenario_identities(text: str, feature: str) -> dict[int, tuple[_Identity, str]]:
    """Per runnable scenario of the feature `text` (an outline counts once per examples row, at the row's
    line): its identity and the name behave runs it under."""
    from behave.model import ScenarioOutline
    from behave.parser import ParserError, parse_feature

    try:
        parsed = parse_feature(text, filename=feature)
    except ParserError as exc:
        raise UnresolvedError(f"{feature}: not a feature file ({exc})") from exc
    found: dict[int, tuple[_Identity, str]] = {}
    if parsed is None:
        return found
    seen: dict[tuple[str, str, tuple[str, ...]], int] = {}
    outline = ""
    for item in parsed.walk_scenarios(with_outlines=True):
        if isinstance(item, ScenarioOutline):
            outline = item.name
            continue
        row = getattr(item, "_row", None)
        base = (feature, outline, tuple(row.cells)) if row is not None else (feature, item.name, ())
        found[item.line] = ((*base, seen.get(base, 0)), item.name)
        seen[base] = seen.get(base, 0) + 1
    return found


def _describe(identity: _Identity) -> str:
    feature, name, cells, place = identity
    row = f" row |{' | '.join(cells)}|" if cells else ""
    nth = f" (occurrence {place + 1})" if place else ""
    return f"{feature} '{name}'{row}{nth}"


class Rev(NamedTuple):
    """A git revision: as given, the full object id it names (a tag peeled to its commit) and that id's
    `git rev-parse --short` form."""

    given: str
    commit: str
    short: str


def resolve_rev(rev: str, flag: str, cwd: Path | None = None) -> Rev:
    """`rev` resolved in the repository at `cwd` (default: the working directory); raises `UnresolvedError`
    naming `flag` when git cannot resolve it."""

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", "rev-parse", *args], cwd=cwd, capture_output=True, text=True, check=False)

    full = git("--verify", "--end-of-options", f"{rev}^{{}}")
    commit = full.stdout.strip()
    if full.returncode != 0 or not commit:
        raise UnresolvedError(f"cannot resolve {flag} {rev}: {full.stderr.strip() or 'no revision'}")
    return Rev(rev, commit, git("--short", commit).stdout.strip())


def tree_overrides(specs: list[str], inputs: list[str], flag: str, input_noun: str) -> dict[str, str]:
    """`{input as given in inputs: rev}` from the `flag` overrides `PATH=REV`, a PATH matched to an input after
    `Path.resolve()`, so any spelling of an input's path names it. Raises `UnresolvedError` on an override
    that is not PATH=REV or whose PATH is no input (`input_noun` names what an input is)."""
    by_path = {Path(p).resolve(): p for p in inputs}
    given: dict[str, str] = {}
    for spec in specs:
        path, sep, rev = spec.rpartition("=")
        if not sep or not path or not rev:
            raise UnresolvedError(f"{flag} {spec} is not PATH=REV")
        name = by_path.get(Path(path).resolve())
        if name is None:
            raise UnresolvedError(f"{flag} {path} is not {input_noun}")
        given[name] = rev
    return given


class _TreeFeatures:
    """The scenario identities of feature files as one commit holds them, read once per file."""

    def __init__(self) -> None:
        self._read: dict[tuple[str, str], dict[int, tuple[_Identity, str]]] = {}

    def identity(self, test_id: str, rev: str, commit: str) -> _Identity:
        feature, line = _split_behave_id(test_id)
        if (commit, feature) not in self._read:
            proc = subprocess.run(["git", "show", f"{commit}:./{feature}"], capture_output=True, check=False)
            if proc.returncode != 0:
                raise UnresolvedError(f"{test_id}: the tree {rev} holds no file {feature}")
            self._read[(commit, feature)] = scenario_identities(proc.stdout.decode("utf-8"), feature)
        found = self._read[(commit, feature)].get(line)
        if found is None:
            raise UnresolvedError(
                f"{test_id}: line {line} of {feature} at the tree {rev} is not a scenario or an examples row"
            )
        return found[0]


def live_behave(path: Path) -> dict[_Identity, str]:
    """`{identity: feature:line}` for every scenario of the live collection at `path` (the JSON of `behave
    --dry-run --format json`), each identity read from the feature file in this working tree."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise UnresolvedError(f"cannot read the live behave collection {path}: {exc}") from exc
    named = [
        (str(e.get("location", "")), str(e.get("name", "")))
        for feature in (data if isinstance(data, list) else [])
        if isinstance(feature, dict)
        for e in feature.get("elements", [])
        if isinstance(e, dict) and e.get("type") == "scenario"
    ]
    if not named:
        raise UnresolvedError(f"no scenario in the live behave collection {path}")
    on_disk: dict[str, dict[int, tuple[_Identity, str]]] = {}
    live: dict[_Identity, str] = {}
    for location, name in named:
        feature, line = _split_behave_id(location)
        if feature not in on_disk:
            try:
                on_disk[feature] = scenario_identities(Path(feature).read_text(encoding="utf-8"), feature)
            except OSError as exc:
                raise UnresolvedError(f"{location}: cannot read {feature} in this tree ({exc})") from exc
        found = on_disk[feature].get(line)
        if found is None or found[1] != name:
            raise UnresolvedError(
                f"the live behave collection {path} names {location} ({name!r}), which {feature} in this tree "
                "does not hold there; collect it again on this tree"
            )
        live[found[0]] = location
    return live


def _behave_ids_of(report: _Rec) -> set[str]:
    """Every behave scenario id `report` names: its test entries and every mutant's and module's references."""
    ids = {test_id for test_id, entry in report["tests"].items() if entry["tier"] == "behave"}
    for mod in report["modules"].values():
        ids.update(mod.get("baseline_red", {}).get("behave", []))
        for mutant in mod.get("mutants", []):
            ids.update(mutant.get("killed_by", {}).get("behave", []))
            ids.update(mutant.get("flaky_by", {}).get("behave", []))
            ids.update(mutant.get("tiers", {}).get("behave", {}).get("ran_ids", []))
    return ids


def _move_behave_ids(report: _Rec, moved: dict[str, str | None]) -> _Rec:
    """`report` with every behave id replaced by its live location (`moved`), a dropped one (None) left out;
    test entries that land on one location are folded into one."""

    def move(ids: list[str]) -> list[str]:
        return list(dict.fromkeys(m for m in (moved[i] for i in ids) if m is not None))

    def by_tier(per_tier: dict[str, list[str]]) -> dict[str, list[str]]:
        return {t: move(ids) if t == "behave" else ids for t, ids in per_tier.items()}

    modules: _Rec = {}
    for rel, mod in report["modules"].items():
        mutants = []
        for m in mod.get("mutants", []):
            tiers = dict(m.get("tiers", {}))
            if "ran_ids" in tiers.get("behave", {}):
                tiers["behave"] = {**tiers["behave"], "ran_ids": move(tiers["behave"]["ran_ids"])}
            killed, flaky = by_tier(m.get("killed_by", {})), by_tier(m.get("flaky_by", {}))
            mutants.append({**m, "killed_by": killed, "flaky_by": flaky, "tiers": tiers})
        modules[rel] = {**mod, "mutants": mutants} if "mutants" in mod else dict(mod)
        if "baseline_red" in mod:
            modules[rel]["baseline_red"] = by_tier(mod["baseline_red"])
    tests: _Rec = {}
    for test_id, entry in report["tests"].items():
        target = moved[test_id] if entry["tier"] == "behave" else test_id
        if target is not None:
            _fold_entry(tests, target, entry)
    return {**report, "modules": modules, "tests": tests}


def reconcile_behave(
    reports: list[_Rec], names: list[str], trees: dict[str, Rev], live: dict[_Identity, str]
) -> list[_Rec]:
    """Each report with its behave ids moved onto the `live` collection: a recorded id is read as its scenario's
    identity at its input's tree (`trees`: `{name: tree}`) and takes the live location of that identity. A
    recorded id whose scenario the live collection lacks is dropped, one stderr line naming it."""
    features = _TreeFeatures()
    told: set[tuple[str, _Identity]] = set()
    out = []
    for report, name in zip(reports, names, strict=True):
        ids = _behave_ids_of(report)
        if not ids:
            out.append(report)
            continue
        if name not in trees:
            raise UnresolvedError(
                f"{name} names behave scenarios ({min(ids)}, ...) and has no tree: "
                f"pass --probe-tree or --tree {name}=REV"
            )
        rev, commit, _ = trees[name]
        moved: dict[str, str | None] = {}
        for test_id in sorted(ids):
            identity = features.identity(test_id, rev, commit)
            moved[test_id] = live.get(identity)
            if moved[test_id] is None and (test_id, identity) not in told:
                told.add((test_id, identity))
                print(
                    f"dropped {test_id} (recorded at {rev}): no live scenario is {_describe(identity)}",
                    file=sys.stderr,
                )
        out.append(_move_behave_ids(report, moved))
    return out


def input_trees(args: argparse.Namespace) -> dict[str, Rev]:
    """`{input name: tree}`: `--probe-tree` for every input, a `--tree INPUT=REV` for its one."""
    names = [str(p) for p in args.inputs]
    overrides = tree_overrides(args.tree, names, "--tree", "an --in input")
    trees = dict.fromkeys(names, resolve_rev(args.probe_tree, "--probe-tree")) if args.probe_tree else {}
    trees.update({name: resolve_rev(rev, "--tree") for name, rev in overrides.items()})
    return trees


def cmd_report(args: argparse.Namespace) -> int:
    reports = []
    for path in args.inputs:
        report, error = load_report(path)
        if report is None:
            return _refuse(error or "unreadable report")
        reports.append(report)
    live: frozenset[str] = frozenset()
    if args.live is not None:
        ids, error = _live_ids(args.live)
        if ids is None:
            return _refuse(error or "unreadable live id file")
        live = ids
    names = [str(p) for p in args.inputs]
    live_scenarios: dict[_Identity, str] = {}
    if args.live_behave is None and (args.probe_tree or args.tree):
        return _refuse("--probe-tree and --tree map behave ids onto --live-behave, which is missing")
    if args.live_behave is not None:
        try:
            live_scenarios = live_behave(args.live_behave)
            reports = reconcile_behave(reports, names, input_trees(args), live_scenarios)
        except UnresolvedError as exc:
            return _refuse(str(exc))
    merged = merge_reports(reports, names)
    universe: dict[str, str] = {}
    if args.live is not None:
        merged["tests"] = {i: e for i, e in merged["tests"].items() if i in live or e["tier"] == "behave"}
        universe = {i: tier_of(i) for i in live}
    universe.update(dict.fromkeys(live_scenarios.values(), "behave"))
    write_report(args.out, merged, universe)
    return 0


def _map_error(needs: dict[str, bool], maps: dict[str, Path | None]) -> str | None:
    """A refusal naming the first map file a needed kind lacks, else None."""
    for kind, needed in needs.items():
        path = maps[kind]
        if needed and (path is None or not path.is_file()):
            return f"missing {kind} map file: {path} (build it first)"
    return None


def _starting_report(args: argparse.Namespace) -> tuple[dict[str, Any] | None, str | None]:
    """The report a run builds on: the one at `--out` under `--resume`, else an empty one."""
    if args.resume and args.out.is_file():
        return load_report(args.out)
    return {"modules": {}, "tests": {}}, None


def cmd_run(args: argparse.Namespace) -> int:
    error = main_tree_error(Path.cwd())
    if error is not None:
        return _refuse(error)
    tiers = tuple(t.strip() for t in args.tiers.split(",") if t.strip())
    unknown = [t for t in tiers if t not in TIERS]
    if unknown or not tiers:
        return _refuse(f"unknown tier {', '.join(unknown) or '(none)'}; allowed: {', '.join(TIERS)}")
    needs = {"pytest": any(t in _PYTEST_TIERS for t in tiers), "behave": "behave" in tiers}
    maps = {"pytest": args.test_map, "behave": args.scenario_map}
    error = _map_error(needs, maps)
    if error is not None:
        return _refuse(error)
    if needs["behave"] and not (Path(sys.executable).parent / "behave").is_file():
        return _refuse("behave is not installed in this environment")
    modules, error = resolve_modules(args.modules, args.guarantees)
    if error is not None:
        return _refuse(error)
    has_model = _MODEL_FILE.is_file()
    if not has_model and not args.allow_no_model:
        return _refuse(_NO_MODEL)

    mutants_from, error = _replay_keys(args.mutants_from, modules)
    if error is not None:
        return _refuse(error)
    exclude = read_id_list(args.exclude_tests) if args.exclude_tests is not None else frozenset()

    report, error = _starting_report(args)
    if report is None:
        return _refuse(error or "unreadable report")
    pending = [m for m in modules if report["modules"].get(m, {"status": "skipped"}).get("status") == "skipped"]
    keys = [f"{SRC_PREFIX}/{m}" for m in pending]
    covers = {kind: read_cover(path, keys) for kind, path in maps.items() if needs[kind] and path is not None}
    universe: dict[str, str] = {}
    if needs["pytest"]:
        universe.update(pytest_universe(args.test_map))
    if needs["behave"]:
        universe.update(behave_universe())
    known = frozenset(universe) if args.exclude_tests is not None else None
    universe = {i: t for i, t in universe.items() if i not in exclude}
    report.update(
        {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "tiers": list(tiers), "max_mutants": args.max_mutants}
    )
    log = _make_log(args.log)
    settings = Settings(
        tiers,
        args.max_mutants,
        args.timeout,
        args.baseline_timeout,
        args.test_timeout,
        log,
        args.confirm_kills,
        args.max_covering,
        args.behave_tags,
        args.baseline_cache,
        code_fingerprint() if args.baseline_cache is not None else "",
        mutants_from,
        exclude,
        known,
    )
    log(f"proof run: {len(pending)}/{len(modules)} modules, tiers={','.join(tiers)}, max-mutants={args.max_mutants}")
    for index, rel in enumerate(pending, 1):
        log(f"module {index}/{len(pending)} {rel}")
        cover = {kind: covers[kind][f"{SRC_PREFIX}/{rel}"] for kind in covers}
        report["modules"][rel] = {**probe_module(rel, cover, settings, report["tests"]), "model": has_model}
        write_report(args.out, report, universe)
    write_report(args.out, report, universe)
    log(f"wrote {args.out} and {args.out.with_name('summary.md')}")
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    report, error = load_report(args.input)
    if report is None:
        return _refuse(error or "unreadable report")
    args.out.write_text(render_summary(report), encoding="utf-8")
    return 0


def cmd_lookup(args: argparse.Namespace) -> int:
    if not args.map.is_file():
        return _refuse(f"missing map file: {args.map}")
    key = f"{SRC_PREFIX}/{args.module.removeprefix(SRC_PREFIX + '/')}"
    entry = read_cover(args.map, [key])[key]
    ids = entry.get(str(args.line), [])
    print(f"{key}:{args.line} is executed by {len(ids)} ids")
    print("\n".join(f"  {i}" for i in ids[: args.show]))
    return 0 if entry else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="probe modules and write the report")
    run.add_argument("--modules", required=True, help="comma list of paths under src/reporails_cli/, or 'guarantees'")
    run.add_argument("--max-mutants", type=int, default=10)
    run.add_argument("--test-map", type=Path, help="pytest map from scripts/test_coverage_map.py")
    run.add_argument("--scenario-map", type=Path, help="behave map from scripts/scenario_coverage.py")
    run.add_argument("--out", type=Path, default=Path("tests/proof/report.json"))
    run.add_argument("--tiers", default=",".join(TIERS))
    run.add_argument("--log", type=Path, help="progress lines, flushed per line")
    run.add_argument("--resume", action="store_true", help="skip modules already in --out")
    run.add_argument("--guarantees", type=Path, default=_DEFAULT_GUARANTEES)
    run.add_argument("--timeout", type=int, default=_MUTANT_TIMEOUT_S, help="seconds per tier per mutant")
    run.add_argument("--baseline-timeout", type=int, default=_BASELINE_TIMEOUT_S)
    run.add_argument(
        "--baseline-cache",
        type=Path,
        help="JSON file sharing unmutated-baseline verdicts across runs; valid for one src/ + tests/ state",
    )
    run.add_argument("--test-timeout", type=int, default=_TEST_TIMEOUT_S, help="seconds per pytest test; 0 = none")
    run.add_argument(
        "--confirm-kills",
        type=int,
        default=_CONFIRM_KILLS,
        help="re-runs a kill must survive on the mutant (and one clean run) before it counts; 0 = off",
    )
    run.add_argument(
        "--max-covering",
        type=int,
        default=_MAX_COVERING,
        help="most covering tests/scenarios run per tier per mutant, picked evenly; 0 = all",
    )
    run.add_argument(
        "--mutants-from",
        type=Path,
        help="JSON {module: [mutant key]} of a recorded sample; plan exactly those mutants, refuse on a missing key",
    )
    run.add_argument(
        "--exclude-tests",
        type=Path,
        help="newline list of pytest node ids / behave scenario ids dropped from every covering set and baseline",
    )
    run.add_argument(
        "--allow-no-model", action="store_true", help="run although the bundled models are absent (lower-bound rates)"
    )
    run.add_argument("--behave-tags", help="behave --tags value for the behave tier, e.g. -api")
    run.set_defaults(func=cmd_run)
    merge = sub.add_parser("report", help="merge run outputs (lanes) into one report.json and the summary.md beside it")
    merge.add_argument("--in", dest="inputs", type=Path, nargs="+", required=True)
    merge.add_argument("--out", type=Path, required=True)
    merge.add_argument(
        "--live",
        type=Path,
        help="newline list of pytest node ids (`pytest --collect-only -q`): keep only those tests and the "
        "behave ones; an id no input names is listed as not reached",
    )
    merge.add_argument(
        "--live-behave",
        type=Path,
        help="the JSON of `behave --dry-run --no-summary --format json -o FILE tests/behave` on this tree: move "
        "each recorded behave id onto the live scenario it names; a live scenario no input names is not reached",
    )
    merge.add_argument("--probe-tree", help="the git rev every input's behave ids were recorded on")
    merge.add_argument(
        "--tree",
        action="append",
        default=[],
        metavar="INPUT=REV",
        help="the git rev one input's behave ids were recorded on, over --probe-tree (repeatable)",
    )
    merge.set_defaults(func=cmd_report)

    render = sub.add_parser("render", help="render summary.md from a report")
    render.add_argument("--in", dest="input", type=Path, required=True)
    render.add_argument("--out", type=Path, required=True)
    render.set_defaults(func=cmd_render)
    lookup = sub.add_parser("lookup", help="the ids a map lists for one source line")
    lookup.add_argument("--map", type=Path, required=True)
    lookup.add_argument("--module", required=True)
    lookup.add_argument("--line", type=int, required=True)
    lookup.add_argument("--show", type=int, default=10)
    lookup.set_defaults(func=cmd_lookup)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
