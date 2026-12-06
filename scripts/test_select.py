#!/usr/bin/env python3
"""Run only the tests a change reaches.

    uv run python scripts/test_select.py {plan|run} [--base REF] [--files PATH ...]
        [--test-map PATH] [--scenario-map PATH] [extra behave args, e.g. --tags=-api]

The changed files are `--files`, or else `git diff --name-only REF` (default `HEAD`: the working tree, staged
changes included) plus the untracked files git does not ignore. A deleted file counts. `plan` prints, for each
changed file, the rule it fell under and what the rule selected, then the totals and the commands `run` would
execute; `run` prints the same, then runs them: pytest on the selected ids (and one run of the selected
`subsys_*` markers), then `scripts/behave_parallel.py` on the selected features and scenarios. It exits non-zero
when any run fails. An empty selection prints `no tests reach this diff; static legs only`.

Two coverage maps scope the selection; `uv run poe test_map` and `uv run poe scenario_map` build them, and each
one printed here carries its path and age. A map that is absent is not an error: the rules below fall back to
markers or to a named fallback. So does an absent `.ails/backbone.yml` (a fresh checkout has none): no subsystem
covers any file, one `backbone absent` line is printed, and rules 2, 3 and 10 take their named fallbacks. A
backbone that is present but unreadable or malformed is refused with exit 2.

Rules, the first match wins, each printed by name:

 1. A Python file under `src/reporails_cli/` with rows in a map selects the pytest ids and behave scenarios whose
    rows cover any line of it.
 2. A Python file there with no rows (a new file, or no map) selects the `subsys_<name>` marker of every backbone
    subsystem (`.ails/backbone.yml`) whose module path equals it or is a parent folder of it, and the behave
    scenarios the behave map shows reaching that subsystem's modules.
 3. Any other file under `src/reporails_cli/` (script, style, page, data) selects what reaches the Python modules
    of its subsystems, else markers as in rule 2.
 4. A `tests/{unit,integration,smoke}/**/test_*.py` file selects itself.
 5. A `tests/behave/*.feature` file selects its whole feature.
 6. A `tests/behave/steps/*.py` file selects the scenarios that use any step it defines, and what its importers
    reach.
 7. A helper `tests/behave/*.{mjs,js,py}` selects the feature named after it, else everything under
    `tests/behave/` that names it, followed through rules 5 to 7.
 8. `tests/behave/environment.py`, `tests/behave/support.py` and `tests/behave/steps/__init__.py` select every
    feature (the `behave-all` fallback).
 9. `pyproject.toml`, `uv.lock`, `tests/conftest.py`, `tests/fixtures/**` and every other file under `tests/`
    select the whole unit suite (the `unit-suite` fallback); a `tests/<name>.py` helper also selects what the
    behave files naming it reach.
10. `framework/rules/**` selects the marker of the subsystem that covers it.
11. `scripts/*` selects the test files that name the script.
12. Anything else (docs, workflows, markdown) reaches no test.

A selected fallback replaces the narrower selections of its tier: `unit-suite` is `pytest tests/unit`,
`behave-all` is every feature through `scripts/behave_parallel.py`. Each prints `FALLBACK <name>: <file> (<reason>)`.
A map id whose test file or scenario line no longer exists is dropped and counted. A pytest id of a live file
that the map's collected-test list (`pytest.tests.json`) no longer holds is widened to its test file and counted,
with a note to rebuild the map. A `run` whose selected pytest ids collect no test fails (exit 5) with that reason.
A relative `--files` path is read from the working folder; one outside the repository is refused with exit 2.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from itertools import batched
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from proof_report import MapError, _load_sibling, pytest_universe, read_cover

ROOT = Path(__file__).resolve().parents[1]
SRC = "src/reporails_cli/"
BEHAVE = "tests/behave"
STEPS = "tests/behave/steps/"
RULE_PACK = "framework/rules/"
BACKBONE = Path(".ails/backbone.yml")
PYTEST_TIERS = ("tests/unit/", "tests/integration/", "tests/smoke/")
DEFAULT_TEST_MAP = Path("tmp/test-maps/pytest.json")
DEFAULT_SCENARIO_MAP = Path("tmp/test-maps/behave.json")
SUITE_FILES = {
    "pyproject.toml": "every test reads the project config",
    "uv.lock": "it pins every dependency the tests run on",
    "tests/conftest.py": "its fixtures reach every test",
}
BEHAVE_WIDE = frozenset({"tests/behave/environment.py", "tests/behave/support.py", "tests/behave/steps/__init__.py"})
HELPER_SUFFIXES = frozenset({".mjs", ".js", ".py"})
SCRIPT_SUFFIXES = frozenset({".mjs", ".js"})
UNIT_SUITE = "unit-suite"
BEHAVE_ALL = "behave-all"
PYTEST_FLAGS = ("-n", "auto", "-p", "no:randomly")
ARGFILE = "@<argfile>"
ARGFILE_FROM = (8, 2)
CHUNK = 200
LISTED = 12
NO_TESTS_COLLECTED = 5

Coverage = dict[str, frozenset[str]]  # source relpath -> ids whose rows cover any line of it
Subsystems = dict[str, tuple[str, ...]]  # subsystem name -> module paths


class SelectError(Exception):
    """A refusal: a git failure, or an unreadable or malformed map or backbone."""


# --- inputs -----------------------------------------------------------------------------------


def load_coverage(path: Path) -> Coverage | None:
    """The map at `path` as `{source relpath: ids}`; None when the file is absent."""
    if not path.is_file():
        return None
    try:
        rows = read_cover(path)
    except MapError as exc:
        raise SelectError(str(exc)) from exc
    except (OSError, ValueError) as exc:
        raise SelectError(f"{path}: unreadable ({exc})") from exc
    return {rel: frozenset(i for ids in table.values() for i in ids) for rel, table in rows.items()}


def collected_ids(path: Path, coverage: Coverage | None) -> frozenset[str] | None:
    """Every pytest id collected when the map at `path` was built; None without a map."""
    if coverage is None:
        return None
    try:
        return frozenset(pytest_universe(path))
    except (OSError, ValueError) as exc:
        raise SelectError(f"{path}: unreadable ({exc})") from exc


def load_subsystems(root: Path) -> Subsystems | None:
    """`{name: module paths}` from the backbone's `subsystems:` block; None when the file is absent.

    The backbone is not tracked, so a fresh checkout has none; an unreadable or malformed one is refused.
    """
    path = root / BACKBONE
    try:
        data: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, yaml.YAMLError) as exc:
        raise SelectError(f"{path}: unreadable ({exc})") from exc
    block = data.get("subsystems") if isinstance(data, dict) else None
    if not isinstance(block, dict):
        raise SelectError(f"{path}: no `subsystems:` block")
    subsystems: Subsystems = {}
    for name, entry in block.items():
        modules = entry.get("modules") if isinstance(entry, dict) else None
        if not isinstance(modules, list) or not all(isinstance(m, str) for m in modules):
            raise SelectError(f"{path}: subsystem {name!r} has no `modules:` list of paths")
        subsystems[str(name)] = tuple(modules)
    return subsystems


def registered_markers() -> frozenset[str]:
    """The `subsys_*` markers `pyproject.toml` registers."""
    found: set[str] = _load_sibling("check_test_markers")._load_subsys_markers()
    return frozenset(found)


def parse_usage(text: str) -> dict[str, list[tuple[str, int]]]:
    """`{steps file: [(feature, step line)]}` from `behave -f steps.usage` output."""
    definition = re.compile(r"^@\w+\(.*\)\s*#\s*(\S+\.py):\d+\s*$")
    use = re.compile(r"^\s+\S.*#\s*(\S+\.feature):(\d+)\s*$")
    uses: dict[str, list[tuple[str, int]]] = {}
    current: str | None = None
    for line in text.splitlines():
        defined = definition.match(line)
        if defined:
            current = defined.group(1)
            uses.setdefault(current, [])
            continue
        used = use.match(line)
        if used and current is not None:
            uses[current].append((used.group(1), int(used.group(2))))
    return uses


class UsageIndex:
    """Which feature steps use each step definition file; one dry run of behave, made on first use."""

    def __init__(self, root: Path) -> None:
        self._root = root
        self._uses: dict[str, list[tuple[str, int]]] | None = None

    def uses(self, steps_file: str) -> list[tuple[str, int]]:
        if self._uses is None:
            self._uses = parse_usage(self._dry_run())
        return self._uses.get(steps_file, [])

    def _dry_run(self) -> str:
        cmd = [sys.executable, "-m", "behave", "--dry-run", "-f", "steps.usage", "--no-summary", BEHAVE]
        proc = subprocess.run(cmd, cwd=self._root, capture_output=True, text=True, check=False)
        if not proc.stdout.strip():
            raise SelectError(f"behave --dry-run over {BEHAVE}: no step usage ({proc.stderr.strip()[-300:]})")
        return proc.stdout


@dataclass(frozen=True)
class Inputs:
    root: Path
    tests: Coverage | None
    scenarios: Coverage | None
    subsystems: Subsystems
    markers: frozenset[str]
    usage: UsageIndex


# --- decisions --------------------------------------------------------------------------------


@dataclass(frozen=True)
class Decision:
    """What one changed file selects, and the rule that selected it."""

    file: str
    rule: str = ""
    pytest: frozenset[str] = frozenset()
    markers: frozenset[str] = frozenset()
    behave: frozenset[str] = frozenset()
    fallbacks: tuple[tuple[str, str], ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def selects(self) -> bool:
        return bool(self.pytest or self.markers or self.behave or self.fallbacks)


def combine(file: str, rule: str, *parts: Decision) -> Decision:
    """The union of the parts' selections under one rule name."""
    fallbacks = dict.fromkeys(f for part in parts for f in part.fallbacks)
    notes = dict.fromkeys(n for part in parts for n in part.notes)
    return Decision(
        file,
        rule,
        pytest=frozenset(i for part in parts for i in part.pytest),
        markers=frozenset(m for part in parts for m in part.markers),
        behave=frozenset(s for part in parts for s in part.behave),
        fallbacks=tuple(fallbacks),
        notes=tuple(notes),
    )


def fallback(file: str, name: str, reason: str) -> Decision:
    return Decision(file, fallbacks=((name, reason),))


def deleted(file: str) -> Decision:
    return Decision(file, notes=(f"{file} is deleted; nothing to run",))


def covers(module: str, path: str) -> bool:
    """A module path covers a file when it is that file or a parent folder of it."""
    return path == module or path.startswith(module.rstrip("/") + "/")


def subsystems_covering(path: str, subsystems: Subsystems) -> tuple[str, ...]:
    return tuple(name for name, modules in subsystems.items() if any(covers(m, path) for m in modules))


def modules_of(names: Iterable[str], subsystems: Subsystems) -> tuple[str, ...]:
    return tuple(module for name in names for module in subsystems[name])


def ids_reaching(coverage: Coverage, modules: Iterable[str]) -> frozenset[str]:
    """Every id whose rows cover any file under one of the module paths."""
    wanted = tuple(modules)
    return frozenset(i for file, ids in coverage.items() if any(covers(m, file) for m in wanted) for i in ids)


def pytest_by_subsystem(path: str, names: tuple[str, ...], inp: Inputs) -> Decision:
    """The markers of the subsystems covering `path`; the unit suite when none has a registered marker."""
    markers = frozenset(f"subsys_{name}" for name in names if f"subsys_{name}" in inp.markers)
    if markers:
        return Decision(path, markers=markers)
    reason = "no registered subsys_* marker covers it" if names else "no backbone subsystem covers it"
    return fallback(path, UNIT_SUITE, reason)


def behave_by_subsystem(path: str, names: tuple[str, ...], inp: Inputs) -> Decision:
    """The scenarios the behave map shows reaching the covering subsystems' modules; all when it cannot say."""
    if not names:
        return fallback(path, BEHAVE_ALL, "no backbone subsystem covers it")
    if inp.scenarios is None:
        return fallback(path, BEHAVE_ALL, "behave map absent, so scenarios cannot be scoped")
    return Decision(path, behave=ids_reaching(inp.scenarios, modules_of(names, inp.subsystems)))


def rule_source_python(path: str, inp: Inputs) -> Decision:
    names = subsystems_covering(path, inp.subsystems)
    test_rows = inp.tests.get(path) if inp.tests is not None else None
    scenario_rows = inp.scenarios.get(path) if inp.scenarios is not None else None
    pytest_part = Decision(path, pytest=test_rows) if test_rows else pytest_by_subsystem(path, names, inp)
    behave_part = Decision(path, behave=scenario_rows) if scenario_rows else behave_by_subsystem(path, names, inp)
    rule = "1 (map rows)" if test_rows or scenario_rows else "2 (subsystem marker)"
    return combine(path, rule, pytest_part, behave_part)


def rule_source_asset(path: str, inp: Inputs) -> Decision:
    names = subsystems_covering(path, inp.subsystems)
    ids = ids_reaching(inp.tests, modules_of(names, inp.subsystems)) if inp.tests is not None else frozenset()
    pytest_part = Decision(path, pytest=ids) if ids else pytest_by_subsystem(path, names, inp)
    return combine(path, "3 (source asset)", pytest_part, behave_by_subsystem(path, names, inp))


def rule_pack(path: str, inp: Inputs) -> Decision:
    return combine(path, "10 (rule pack)", pytest_by_subsystem(path, subsystems_covering(path, inp.subsystems), inp))


def named_in(pattern: re.Pattern[str], files: Iterator[Path], root: Path, skip: str) -> list[str]:
    """The repo paths among `files` whose text matches `pattern`."""
    found: list[str] = []
    for file in files:
        rel = file.relative_to(root).as_posix()
        if (
            rel != skip
            and "__pycache__" not in rel
            and pattern.search(file.read_text(encoding="utf-8", errors="replace"))
        ):
            found.append(rel)
    return found


def name_pattern(name: str) -> re.Pattern[str]:
    return re.compile(rf"(?<!\w){re.escape(name)}(?!\w)")


def behave_importers(path: str, inp: Inputs) -> list[str]:
    """Files under `tests/behave/` that name `path`: its basename for a script, its module name for Python."""
    target = Path(path)
    name = target.name if target.suffix in SCRIPT_SUFFIXES else target.stem
    files = (f for f in sorted((inp.root / BEHAVE).rglob("*")) if f.is_file() and f.suffix in HELPER_SUFFIXES)
    return named_in(name_pattern(name), files, inp.root, path)


def scenarios_using(uses: Iterable[tuple[str, int]], root: Path) -> frozenset[str]:
    """The scenarios whose steps sit on the given feature step lines; a background step selects its feature."""
    from behave.parser import parse_file

    step_lines: dict[str, set[int]] = {}
    for feature, line in uses:
        step_lines.setdefault(feature, set()).add(line)
    picked: set[str] = set()
    for rel, lines in step_lines.items():
        feature = parse_file(str(root / rel))
        if feature.background is not None and any(step.line in lines for step in feature.background.steps):
            picked.add(rel)
            continue
        picked.update(
            f"{rel}:{scenario.line}"
            for scenario in feature.walk_scenarios()
            if any(step.line in lines for step in scenario.steps)
        )
    return frozenset(picked)


def behave_reach(path: str, inp: Inputs, seen: set[str]) -> Decision:
    """What a file under `tests/behave/` reaches: rules 5 to 8, followed through the files that name it."""
    if path in seen:
        return Decision(path)
    seen.add(path)
    if path.endswith(".feature"):
        return Decision(path, behave=frozenset({path})) if (inp.root / path).is_file() else deleted(path)
    if path in BEHAVE_WIDE:
        return fallback(path, BEHAVE_ALL, "every scenario loads it")
    if path.startswith(STEPS):
        return steps_reach(path, inp, seen)
    return helper_reach(path, inp, seen)


def steps_reach(path: str, inp: Inputs, seen: set[str]) -> Decision:
    if not (inp.root / path).is_file():
        return fallback(path, BEHAVE_ALL, "deleted, so the scenarios that used its steps are unknown")
    own = Decision(path, behave=scenarios_using(inp.usage.uses(path), inp.root))
    users = [behave_reach(user, inp, seen) for user in behave_importers(path, inp)]
    return combine(path, "", own, *users)


def helper_reach(path: str, inp: Inputs, seen: set[str]) -> Decision:
    feature = f"{BEHAVE}/{Path(path).stem}.feature"
    if (inp.root / feature).is_file():
        return behave_reach(feature, inp, seen)
    users = behave_importers(path, inp)
    if not users:
        return fallback(path, BEHAVE_ALL, "no feature or behave file names it")
    return combine(path, "", *(behave_reach(user, inp, seen) for user in users))


def behave_rule(path: str) -> str:
    if path.endswith(".feature"):
        return "5 (feature)"
    if path in BEHAVE_WIDE:
        return "8 (behave-wide file)"
    return "6 (step definitions)" if path.startswith(STEPS) else "7 (behave helper)"


def rule_behave_tree(path: str, inp: Inputs) -> Decision:
    if Path(path).suffix not in HELPER_SUFFIXES | {".feature"} or (path.endswith(".feature") and path.count("/") != 2):
        return Decision(path, "12 (no test reaches it)")
    reached = behave_reach(path, inp, set())
    return replace(reached, rule=behave_rule(path))


def rule_suite_wide(path: str, inp: Inputs) -> Decision:
    reason = SUITE_FILES.get(path, "a shared test file; the tests that use it are not tracked")
    parts = [fallback(path, UNIT_SUITE, reason)]
    helper = path.startswith("tests/") and path.count("/") == 1 and path.endswith(".py")
    if helper and Path(path).name not in {"conftest.py", "__init__.py"}:
        seen = {path}
        parts += [behave_reach(user, inp, seen) for user in behave_importers(path, inp)]
    return combine(path, "9 (suite-wide file)", *parts)


def rule_script(path: str, inp: Inputs) -> Decision:
    """The test files under `tests/` that name the script."""
    tests = (f for tier in PYTEST_TIERS for f in sorted((inp.root / tier).rglob("test_*.py")))
    named = named_in(name_pattern(Path(path).stem), tests, inp.root, path)
    return Decision(path, "11 (script)", pytest=frozenset(named))


def rule_tests_tree(path: str, inp: Inputs) -> Decision:
    name = Path(path).name
    if path.startswith(PYTEST_TIERS) and name.startswith("test_") and name.endswith(".py"):
        found = Decision(path, pytest=frozenset({path})) if (inp.root / path).is_file() else deleted(path)
        return replace(found, rule="4 (test file)")
    if path.startswith(BEHAVE + "/"):
        return rule_behave_tree(path, inp)
    if path.endswith(".md") and not path.startswith("tests/fixtures/"):
        return Decision(path, "12 (no test reaches it)")
    return rule_suite_wide(path, inp)


def decide(path: str, inp: Inputs) -> Decision:
    """The decision for one changed file; a file that selects nothing says so."""
    decision = rule_for(path, inp)
    if decision.selects or decision.notes:
        return decision
    return replace(decision, notes=(f"no test reaches {path}",))


def rule_for(path: str, inp: Inputs) -> Decision:
    if path.startswith(SRC):
        return rule_source_python(path, inp) if path.endswith(".py") else rule_source_asset(path, inp)
    if path.startswith("tests/"):
        return rule_tests_tree(path, inp)
    if path in SUITE_FILES:
        return rule_suite_wide(path, inp)
    if path.startswith(RULE_PACK):
        return rule_pack(path, inp)
    if path.startswith("scripts/"):
        return rule_script(path, inp)
    return Decision(path, "12 (no test reaches it)")


# --- plan -------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Plan:
    decisions: tuple[Decision, ...]
    pytest: tuple[str, ...]
    markers: tuple[str, ...]
    behave: tuple[str, ...]
    fallbacks: frozenset[str]
    dropped: tuple[str, ...]

    @property
    def empty(self) -> bool:
        return not (self.pytest or self.markers or self.behave or self.fallbacks)


def current_scenarios() -> frozenset[str]:
    ids: list[str] = _load_sibling("scenario_coverage").scenario_ids(None)
    return frozenset(ids)


def narrow_pytest(
    selected: set[str], fallbacks: set[str], root: Path, universe: frozenset[str] | None = None
) -> tuple[list[str], list[str]]:
    """The pytest args to run and the notes on what was dropped or widened.

    An id whose test file is gone is dropped. With `universe` (every id collected when the map was built), an id
    of a live file that is not in it is widened to its test file.
    """
    dropped: list[str] = []
    live = {arg for arg in selected if (root / arg.split("::", 1)[0]).exists()}
    if len(live) != len(selected):
        dropped.append(f"dropped {len(selected) - len(live)} pytest id(s) whose test file no longer exists")
    if universe is not None:
        stale = {arg for arg in live if "::" in arg and arg not in universe}
        if stale:
            live = (live - stale) | {arg.split("::", 1)[0] for arg in stale}
            dropped.append(
                f"widened {len(stale)} pytest id(s) missing from the collected tests to their test file; "
                "rebuild with: uv run poe test_map"
            )
    files = {arg for arg in live if "::" not in arg}
    live = {arg for arg in live if "::" not in arg or arg.split("::", 1)[0] not in files}
    if UNIT_SUITE in fallbacks:
        live = {arg for arg in live if not arg.startswith("tests/unit/")}
    return sorted(live), dropped


def narrow_behave(selected: set[str], fallbacks: set[str]) -> tuple[list[str], list[str]]:
    """The behave selectors to run and the notes on what was dropped."""
    if BEHAVE_ALL in fallbacks:
        return [], []
    whole = {s for s in selected if ":" not in s}
    picked = {s for s in selected if ":" in s and s.split(":", 1)[0] not in whole}
    if not picked:
        return sorted(whole), []
    valid = current_scenarios()
    live = {s for s in picked if s in valid}
    gone = len(picked) - len(live)
    notes = [f"dropped {gone} scenario id(s) that no longer start a scenario"] if gone else []
    return sorted(whole | live), notes


def build_plan(decisions: list[Decision], root: Path, universe: frozenset[str] | None = None) -> Plan:
    fallbacks = {name for d in decisions for name, _ in d.fallbacks}
    pytest, pytest_notes = narrow_pytest({i for d in decisions for i in d.pytest}, fallbacks, root, universe)
    behave, behave_notes = narrow_behave({s for d in decisions for s in d.behave}, fallbacks)
    markers = sorted({m for d in decisions for m in d.markers})
    return Plan(
        tuple(decisions),
        tuple(pytest),
        tuple(markers),
        tuple(behave),
        frozenset(fallbacks),
        tuple(pytest_notes + behave_notes),
    )


@dataclass(frozen=True)
class Command:
    display: str
    argv: tuple[str, ...]
    ids: tuple[str, ...] = ()
    ok_codes: tuple[int, ...] = (0,)


def pytest_command(args: Iterable[str], ids: tuple[str, ...] = (), *, strict: bool = False) -> Command:
    """A pytest run; a `strict` one (a selection of ids) fails when it collects nothing."""
    tail = (*args, *PYTEST_FLAGS)
    shown = " ".join(f"@<argfile: {len(ids)} ids>" if arg == ARGFILE else shlex.quote(arg) for arg in tail)
    ok = (0,) if strict else (0, NO_TESTS_COLLECTED)
    return Command(f"pytest {shown}", (sys.executable, "-m", "pytest", *tail), ids, ok)


def supports_argfile() -> bool:
    major, minor = (int(part) for part in importlib.metadata.version("pytest").split(".")[:2])
    return (major, minor) >= ARGFILE_FROM


def commands(plan: Plan, extra: list[str], argfile: bool) -> list[Command]:
    """The commands `run` executes: pytest first, then behave."""
    out: list[Command] = []
    if UNIT_SUITE in plan.fallbacks:
        out.append(pytest_command(["tests/unit"]))
    if plan.pytest and argfile:
        out.append(pytest_command([ARGFILE], plan.pytest, strict=True))
    if plan.pytest and not argfile:
        out += [pytest_command(chunk, strict=True) for chunk in batched(plan.pytest, CHUNK)]
    if plan.markers:
        folders = ["tests/integration"] if UNIT_SUITE in plan.fallbacks else ["tests/unit", "tests/integration"]
        out.append(pytest_command([*folders, "-m", f"({' or '.join(plan.markers)}) and not slow"]))
    if BEHAVE_ALL in plan.fallbacks or plan.behave:
        selectors = [] if BEHAVE_ALL in plan.fallbacks else list(plan.behave)
        tail = ["scripts/behave_parallel.py", *selectors, *extra]
        out.append(Command(f"python {shlex.join(tail)}", (sys.executable, *tail)))
    return out


# --- rendering --------------------------------------------------------------------------------


def listed(items: Iterable[str]) -> str:
    shown = sorted(items)
    more = f" ... and {len(shown) - LISTED} more" if len(shown) > LISTED else ""
    return ", ".join(shown[:LISTED]) + more


def describe(decision: Decision) -> list[str]:
    parts = []
    if decision.pytest:
        parts.append(f"pytest {len(decision.pytest)}: {listed(decision.pytest)}")
    if decision.markers:
        parts.append(f"markers: {listed(decision.markers)}")
    if decision.behave:
        parts.append(f"behave {len(decision.behave)}: {listed(decision.behave)}")
    head = f"  rule {decision.rule}" + (f" -> {'; '.join(parts)}" if parts else "")
    fallbacks = [f"  FALLBACK {name}: {decision.file} ({reason})" for name, reason in decision.fallbacks]
    return [head, *fallbacks, *(f"  {note}" for note in decision.notes)]


def render(plan: Plan, cmds: list[Command]) -> list[str]:
    lines: list[str] = []
    for decision in plan.decisions:
        lines += ["", decision.file, *describe(decision)]
    counts = (len(plan.pytest), len(plan.markers), len(plan.behave))
    lines += ["", "totals: pytest {} id(s) or file(s), markers {}, behave {} selector(s)".format(*counts)]
    lines += [f"  fallbacks: {', '.join(sorted(plan.fallbacks))}"] if plan.fallbacks else []
    lines += [f"  {note}" for note in plan.dropped]
    if plan.empty:
        lines.append("no tests reach this diff; static legs only")
    lines += ["", "commands:", *(f"  {n}. {cmd.display}" for n, cmd in enumerate(cmds, 1))] if cmds else []
    return lines


def map_line(label: str, path: Path, coverage: Coverage | None, hint: str, now: float) -> str:
    shown = path.relative_to(ROOT) if path.is_relative_to(ROOT) else path
    if coverage is None:
        return f"map absent: {shown} — build it with: uv run poe {hint}"
    seconds = max(0, int(now - path.stat().st_mtime))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    age = f"{days}d {hours}h" if days else f"{hours}h {rest // 60}m" if hours else f"{rest // 60}m"
    return f"{label} map: {shown} (age {age}, {len(coverage)} source files)"


# --- changed files ----------------------------------------------------------------------------


def git_names(root: Path, *args: str) -> list[str]:
    """The names a git listing command prints; `args` is the subcommand and its options, `-z` goes right after it."""
    command, *rest = args
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), command, "-z", *rest], capture_output=True, text=True, check=False
        )
    except OSError as exc:
        raise SelectError(f"git: {exc}") from exc
    if proc.returncode != 0:
        raise SelectError(f"git {' '.join(args)}: {proc.stderr.strip() or f'exit {proc.returncode}'}")
    return [name for name in proc.stdout.split("\0") if name]


def changed_files(root: Path, base: str, files: list[str] | None) -> list[str]:
    if files is not None:
        return sorted({repo_path(root, raw) for raw in files})
    tracked = git_names(root, "diff", "--name-only", "--no-renames", base, "--")
    untracked = git_names(root, "ls-files", "--others", "--exclude-standard")
    return sorted({*tracked, *untracked})


def repo_path(root: Path, raw: str) -> str:
    """`raw` (absolute, or relative to the working folder) as a path relative to the repository root."""
    path = Path(os.path.normpath(Path.cwd() / raw))
    if not path.is_relative_to(root):
        raise SelectError(f"{raw}: outside the repository {root}")
    return path.relative_to(root).as_posix()


# --- entry ------------------------------------------------------------------------------------


def run_command(cmd: Command, root: Path) -> int:
    print(f"$ {cmd.display}", flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        argfile = Path(tmp) / "ids.txt"
        argfile.write_text("\n".join(cmd.ids) + "\n", encoding="utf-8")
        argv = [f"@{argfile}" if arg == ARGFILE else arg for arg in cmd.argv]
        code = subprocess.run(argv, cwd=root, check=False).returncode
    if code == NO_TESTS_COLLECTED:
        if code in cmd.ok_codes:
            print("no tests collected by this selection", flush=True)
        else:
            print(
                "test_select: the selected pytest ids collected no tests (a stale map?); "
                "rebuild with: uv run poe test_map",
                file=sys.stderr,
                flush=True,
            )
    return 0 if code in cmd.ok_codes else code


def parse_args(argv: list[str] | None) -> tuple[argparse.Namespace, list[str]]:
    parser = argparse.ArgumentParser(prog="test_select.py", description=__doc__.split("\n\n")[0], allow_abbrev=False)
    parser.add_argument("command", choices=("plan", "run"))
    parser.add_argument("--base", default="HEAD", help="git ref the working tree is compared with (default: HEAD)")
    parser.add_argument("--files", nargs="+", help="changed paths, in place of the git diff")
    parser.add_argument("--test-map", type=Path, default=ROOT / DEFAULT_TEST_MAP)
    parser.add_argument("--scenario-map", type=Path, default=ROOT / DEFAULT_SCENARIO_MAP)
    return parser.parse_known_args(argv)


def select(args: argparse.Namespace, extra: list[str]) -> tuple[list[str], list[Command]]:
    """The plan's printable lines and the commands `run` executes."""
    tests = load_coverage(args.test_map)
    scenarios = load_coverage(args.scenario_map)
    subsystems = load_subsystems(ROOT)
    inp = Inputs(ROOT, tests, scenarios, subsystems or {}, registered_markers(), UsageIndex(ROOT))
    files = changed_files(ROOT, args.base, args.files)
    source = "--files" if args.files is not None else f"git diff {args.base} plus untracked"
    now = time.time()
    header = [
        f"changed files: {len(files)} ({source})",
        map_line("pytest", args.test_map, tests, "test_map", now),
        map_line("behave", args.scenario_map, scenarios, "scenario_map", now),
    ]
    if subsystems is None:
        header.append(f"backbone absent: {BACKBONE} — subsystem markers unavailable")
    plan = build_plan([decide(path, inp) for path in files], ROOT, collected_ids(args.test_map, tests))
    cmds = commands(plan, extra, supports_argfile())
    return [*header, *render(plan, cmds)], cmds


def main(argv: list[str] | None = None) -> int:
    args, extra = parse_args(argv)
    try:
        lines, cmds = select(args, extra)
    except SelectError as exc:
        print(f"test_select: {exc}", file=sys.stderr)
        return 2
    print("\n".join(lines), flush=True)
    if args.command == "plan":
        return 0
    results = [run_command(cmd, ROOT) for cmd in cmds]
    return 1 if any(results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
