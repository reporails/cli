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

The first rule whose path matches is the file's rule, printed by name. A rule selects the union of every edge it
names, never only the first that holds; a named fallback stands in only where no edge of its tier is known.

 1. A file under `src/reporails_cli/` that tests or scenarios are tagged with (`@pytest.mark.module("<path>")`,
    `@module:<path>`) selects exactly those: a pytest id each, or the whole test file when every test in it is
    tagged, and a behave scenario each as `feature:line`. A file under `core/platform/{contract,dto,policy}/` also
    selects the `subsys_<name>` marker and the `@subsys_<name>` scenarios of every backbone subsystem
    (`.ails/backbone.yml`) whose modules import it, directly or through other modules, printed by name; the tagged
    selection never replaces that. A tagged file under `scripts/` or `.githooks/` selects the same way; a script
    also keeps rule 11.
 2. A shared-layer file no test is tagged with selects those dependent subsystems alone.
 3. Any other Python file there selects the pytest ids and behave scenarios the maps' rows cover for it (plus the
    test files that import it) when a map holds rows for it, plus the `subsys_<name>` markers some test carries and
    the `@subsys_<name>` scenarios of the backbone subsystems covering it; else the `subsys_<name>` marker and
    `@subsys_<name>` scenarios of every backbone subsystem whose module path equals it or is a parent folder of
    it. A file no subsystem
    covers, or whose covering markers no test or scenario is tagged with, prints
    `FALLBACK reach-all: <file> (<reason>)` and runs every pytest suite and every feature.
    A non-Python file there (script, style, page, data) with no module tag selects what reaches the Python modules
    of its subsystems (the behave scenarios by the map, else by the static reach), plus their markers.
 4. A `tests/{unit,integration,smoke}/**/test_*.py` file selects itself.
 5. A `tests/behave/*.feature` file selects its whole feature.
 6. A `tests/behave/steps/*.py` file selects the scenarios that use any step it defines or any step of a step module
    that hands work to it through `context.execute_steps` (followed back to the end; a module whose hand-off is not
    written in the call or matches no step definition counts for every steps file, and the plan counts them), and
    what its importers reach. A background step is used by every scenario of its feature.
 7. A helper `tests/behave/*.{mjs,js,py}` selects the feature named after it and everything under `tests/behave/`
    that names it, followed through rules 5 to 7; every feature when neither exists.
 8. `tests/behave/environment.py`, `tests/behave/support.py` and `tests/behave/steps/__init__.py` select every
    feature (the `behave-all` fallback).
 9. A shared file selects the whole suite of every tier that can read it: `pyproject.toml` and `uv.lock` the
    `unit-suite`, `integration-suite`, `smoke-suite` and `behave-all` fallbacks; `tests/fixtures/**` the same four;
    `tests/conftest.py` the three pytest suites; any other file under `tests/unit/`, `tests/integration/` or
    `tests/smoke/` (a conftest, a helper) that tier's suite; a `tests/<name>.py` helper the three pytest suites;
    every other file under `tests/` the `unit-suite`. Each of them (a package `__init__.py` and a file whose sets
    already hold `behave-all` aside) also selects what the behave files naming it, or naming a `tests/<name>.py`
    helper that names it, reach.
10. `framework/rules/**` selects the marker of the subsystem that covers it.
11. `scripts/*` selects what every code file under `tests/` (fixture data aside) that names the script selects
    by rules 4 to 9: a test file itself, a conftest or helper its tier's suite, a behave file what it reaches.
12. Anything else (docs, workflows, markdown) reaches no test.

A changed file under `src/`, `framework/` or `scripts/*.py` also runs the `architecture-floors` leg,
`pytest tests/unit/architecture`, printed as `LEG architecture-floors` in the totals: those tests read the source
as text, so no map row or marker reaches them. The `unit-suite` fallback holds it.

The static reach stands in for an absent behave map. It is derived without running a scenario: each scenario's
step definition modules (one `behave --dry-run`), the `reporails_cli` modules those modules import (the behave
helpers they import, followed one level), the subcommand each launches (`"xray"` in a step module, `ails check` in
a step text, resolved to its command module through the registrations `interfaces/cli/main.py` imports;
`reporails-mcp` to `interfaces/mcp/`), and the import graph of `src/reporails_cli` from there. A step module that
hands work to another step through `context.execute_steps(...)` also reaches what the step module defining that
step reaches, followed to the end: the text written in the call (an f-string hole matched as a word, then as a
number) is matched against every step definition the dry run lists, with behave's own step matcher. A scenario
reaches a subsystem when any module in that closure is covered by it. A scenario that launches `ails` with no
subcommand to resolve, or hands off a step text that matches no step definition (or is not written in the call), is
selected for every covered change, and the plan counts each kind. A subsystem no scenario reaches selects
`behave-all`. `static behave reach: <N> scenarios, <M> step modules, <t>s` is printed when the reach is built. With
a behave map, the map narrows and the static reach is not built.

A selected fallback replaces the narrower selections of its tier: `unit-suite` is `pytest tests/unit`,
`integration-suite` `pytest tests/integration`, `smoke-suite` `pytest tests/smoke`, and `behave-all` every feature
through `scripts/behave_parallel.py`. Each prints `FALLBACK <name>: <file> (<reason>)`. A pytest id whose test file
no longer exists, or a scenario id whose line no scenario of its feature holds (the rule `behave_parallel.py` selects
by), is dropped and counted. A pytest id of a live file
that the map's collected-test list (`pytest.tests.json`) no longer holds is widened to its test file and counted,
with a note to rebuild the map. A `run` whose selected pytest ids collect no test fails (exit 5) with that reason.
A relative `--files` path is read from the working folder; one outside the repository is refused with exit 2.
"""

from __future__ import annotations

import argparse
import ast
import importlib.metadata
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from itertools import batched
from pathlib import Path
from types import ModuleType
from typing import Protocol

sys.path.insert(0, str(Path(__file__).resolve().parent))
from import_graph import build_graph, module_name, resolve
from proof_report import MapError, _load_sibling, pytest_universe, read_cover
from test_tags import (
    BACKBONE_NAME,
    SHARED_LAYERS,
    SOURCE_ROOTS,
    SRC_PACKAGE,
    TESTS_DIR,
    TagRecord,
    all_records,
    load_backbone_subsystems,
    registered_subsystem_markers,
    subsystems_of,
)

ROOT = Path(__file__).resolve().parents[1]
BEHAVE = "tests/behave"
STEPS = "tests/behave/steps/"
RULE_PACK = "framework/rules/"
PYTEST_TIERS = ("tests/unit/", "tests/integration/", "tests/smoke/")
DEFAULT_TEST_MAP = Path("tmp/test-maps/pytest.json")
DEFAULT_SCENARIO_MAP = Path("tmp/test-maps/behave.json")
UNIT_SUITE = "unit-suite"
INTEGRATION_SUITE = "integration-suite"
SMOKE_SUITE = "smoke-suite"
BEHAVE_ALL = "behave-all"
REACH_ALL = "reach-all"
RULE_REACH_ALL = "3 (reach-all fallback)"
SUITE_FOLDERS = {UNIT_SUITE: "tests/unit", INTEGRATION_SUITE: "tests/integration", SMOKE_SUITE: "tests/smoke"}
PYTEST_SUITES = tuple(SUITE_FOLDERS)
EVERY_SUITE = (*PYTEST_SUITES, BEHAVE_ALL)
SHARED_FILES: dict[str, tuple[tuple[str, ...], str]] = {  # file -> (the named sets it selects, why)
    "pyproject.toml": (EVERY_SUITE, "every test reads the project config"),
    "uv.lock": (EVERY_SUITE, "it pins every dependency the tests run on"),
    "tests/conftest.py": (PYTEST_SUITES, "its fixtures reach every pytest test"),
}
SHARED_FOLDERS: dict[str, tuple[tuple[str, ...], str]] = {  # folder -> (the named sets a file under it selects, why)
    "tests/fixtures/": (EVERY_SUITE, "fixture data; the tests that read it are not tracked"),
    "tests/unit/": ((UNIT_SUITE,), "a shared unit-test file; the tests that use it are not tracked"),
    "tests/integration/": (
        (INTEGRATION_SUITE,),
        "a shared integration-test file; the tests that use it are not tracked",
    ),
    "tests/smoke/": ((SMOKE_SUITE,), "a shared smoke-test file; the tests that use it are not tracked"),
}
TEST_HELPER = (PYTEST_SUITES, "a shared test helper; the tests that import it are not tracked")
OTHER_TEST_FILE = ((UNIT_SUITE,), "a shared test file; the tests that use it are not tracked")
FLOORS = "architecture-floors"
FLOORS_FOLDER = "tests/unit/architecture"
# What the architecture tests read: the package and the rule pack as text, and the top-level `scripts/*.py` files,
# which `call_shape.script_files` builds with the package and counts as callers.
FLOORS_READ = (f"{SRC_PACKAGE}/", "framework/")
FLOORS_SCRIPTS = "scripts"
BEHAVE_WIDE = frozenset({"tests/behave/environment.py", "tests/behave/support.py", "tests/behave/steps/__init__.py"})
HELPER_SUFFIXES = frozenset({".mjs", ".js", ".py"})
SCRIPT_SUFFIXES = frozenset({".mjs", ".js"})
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


class TagIndex:
    """The module and subsystem tags of every pytest test and behave scenario; read on first use."""

    def __init__(self, root: Path) -> None:
        self._root = root
        self._records: list[TagRecord] | None = None

    def _all(self) -> list[TagRecord]:
        if self._records is None:
            self._records = all_records(self._root)
        return self._records

    def of(self, path: str) -> tuple[frozenset[str], frozenset[str]]:
        """The pytest ids and behave `feature:line` ids tagged with the module `path`.

        A pytest file becomes the file path itself when every test in it is tagged with the module."""
        records = self._all()
        hits = [r for r in records if path in r.modules]
        scenarios = frozenset(r.key for r in hits if r.path.endswith(".feature"))
        tests = [r for r in hits if not r.path.endswith(".feature")]
        total: dict[str, int] = {}
        for rec in records:
            if not rec.path.endswith(".feature"):
                total[rec.path] = total.get(rec.path, 0) + 1
        matched: dict[str, int] = {}
        for rec in tests:
            matched[rec.path] = matched.get(rec.path, 0) + 1
        ids = {r.path if matched[r.path] == total[r.path] else r.key for r in tests}
        return frozenset(ids), scenarios

    def tagged(self, markers: Iterable[str]) -> bool:
        """Whether any pytest test or behave scenario carries one of the `subsys_*` markers."""
        wanted = frozenset(markers)
        return any(r.markers & wanted for r in self._all())

    def scenarios_of(self, markers: Iterable[str]) -> frozenset[str]:
        """The behave scenarios tagged with any of the `subsys_*` markers."""
        wanted = frozenset(markers)
        return frozenset(r.key for r in self._all() if r.path.endswith(".feature") and r.markers & wanted)


class Dependents:
    """The backbone subsystems whose modules import a file, directly or through other modules, by the runtime
    import graph; built on first use."""

    def __init__(self, root: Path, subsystems: Subsystems) -> None:
        self._root = root
        self._subsystems = subsystems
        self._graph: SrcGraph | None = None

    def of(self, path: str) -> tuple[str, ...]:
        if self._graph is None:
            self._graph = load_src_graph(self._root)
        graph = self._graph
        target = next((mod for mod, file in graph.files.items() if file == path), None)
        importers: dict[str, set[str]] = {}
        for mod, deps in graph.deps.items():
            for dep in deps:
                importers.setdefault(dep, set()).add(mod)
        reached: set[str] = set()
        todo = [target] if target is not None else []
        while todo:
            for mod in importers.get(todo.pop(), ()):
                if mod not in reached:
                    reached.add(mod)
                    todo.append(mod)
        names: set[str] = set()
        for mod in reached:
            file = graph.files.get(mod)
            if file is not None and file != path:
                names |= subsystems_of(file, self._subsystems)
        return tuple(sorted(names))


@dataclass(frozen=True)
class StepDefinition:
    step_type: str  # `given`, `when`, `then`, or `step` (any)
    pattern: str | None  # the matcher pattern; None when the listing does not quote it
    file: str


@dataclass(frozen=True)
class StepUsage:
    uses: dict[str, list[tuple[str, int]]]  # steps file -> [(feature, step line)]
    definitions: tuple[StepDefinition, ...]  # every definition listed, the unused ones included


def parse_usage(text: str) -> StepUsage:
    """The step uses per steps file, and every step definition, from `behave -f steps.usage` output."""
    definition = re.compile(r"^(\s*)@(\w+)\((.*)\)\s*#\s*(\S+\.py):\d+\s*$")
    use = re.compile(r"^\s+\S.*#\s*(\S+\.feature):(\d+)\s*$")
    uses: dict[str, list[tuple[str, int]]] = {}
    definitions: list[StepDefinition] = []
    current: str | None = None
    for line in text.splitlines():
        defined = definition.match(line)
        if defined:
            indent, step_type, quoted, current = defined.groups()
            pattern = quoted[1:-1] if len(quoted) >= 2 and quoted[0] == quoted[-1] and quoted[0] in "'\"" else None
            definitions.append(StepDefinition(step_type, pattern, current))
            uses.setdefault(current, [])
            current = None if indent else current
            continue
        used = use.match(line)
        if used and current is not None:
            uses[current].append((used.group(1), int(used.group(2))))
    return StepUsage(uses, tuple(definitions))


class UsageIndex:
    """Which feature steps use each step definition file; one dry run of behave, made on first use."""

    def __init__(self, root: Path) -> None:
        self._root = root
        self._usage: StepUsage | None = None

    def _parsed(self) -> StepUsage:
        if self._usage is None:
            self._usage = parse_usage(self._dry_run())
        return self._usage

    def all(self) -> dict[str, list[tuple[str, int]]]:
        return self._parsed().uses

    def uses(self, steps_file: str) -> list[tuple[str, int]]:
        return self.all().get(steps_file, [])

    def definitions(self) -> tuple[StepDefinition, ...]:
        return self._parsed().definitions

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
    handoffs: Handoffs
    reach: StaticReach
    importers: TestImporters
    tags: TagIndex
    dependents: Dependents


# --- static behave reach ----------------------------------------------------------------------

CLI_PACKAGE = "reporails_cli"
CLI_MAIN = f"{CLI_PACKAGE}.interfaces.cli.main"
MCP_FOLDER = f"{SRC_PACKAGE}/interfaces/mcp/"
LAUNCH_NAMES = frozenset({"AILS_BIN", "run_ails"})
MCP_NAMES = frozenset({"MCP_BIN"})
MCP_SCRIPT = "reporails-mcp"
ASKS_AILS = re.compile(r"(?<![\w-])ails\s+([a-z][\w-]*)")
HANDOFF = "execute_steps"
STEP_KEYWORDS = {"Given": "given", "When": "when", "Then": "then"}
CONTINUATIONS = frozenset({"And", "But", "*"})
OPEN_LAUNCH_NOTE = "scenario(s) launch ails with no subcommand to resolve, selected for every change"
OPEN_HANDOFF_NOTE = "scenario(s) hand work to a step text that matches no step definition, selected for every change"
UNKNOWN_HANDOFF_NOTE = (
    "step module(s) hand work to a step text that matches no step definition; their scenarios are selected for "
    "every steps change"
)
HOLE_FILLS = ("x", "1")  # what an f-string hole of a handed-off step text is matched as: a word, then a number


def parse_module(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"))


def command_names(tree: ast.Module) -> set[str]:
    """The subcommands a module registers: `@x.command("n")` (else the function name) and `Typer(name="n")`."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            for deco in node.decorator_list:
                if isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute) and deco.func.attr == "command":
                    first = deco.args[0] if deco.args else None
                    given = first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else None
                    names.add(given or node.name.replace("_", "-"))
        elif isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", "")) == "Typer":
            names.update(
                kw.value.value
                for kw in node.keywords
                if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str)
            )
    return names


@dataclass(frozen=True)
class SrcGraph:
    """The runtime import graph of `src/reporails_cli`, and the module each `ails` subcommand lives in."""

    files: dict[str, str]  # dotted module -> repo-relative path
    deps: dict[str, frozenset[str]]  # dotted module -> dotted modules it imports at runtime
    commands: dict[str, str]  # subcommand -> dotted module registering it

    def closure(self, seeds: Iterable[str]) -> frozenset[str]:
        """The modules reached from `seeds`, with the package `__init__` files their imports run."""
        reached: set[str] = set()
        todo = list(seeds)
        while todo:
            mod = todo.pop()
            if mod in reached or mod not in self.files:
                continue
            reached.add(mod)
            parents = (".".join(mod.split(".")[:n]) for n in range(1, mod.count(".") + 1))
            todo += [*self.deps.get(mod, ()), *parents]
        return frozenset(reached)


def load_src_graph(root: Path) -> SrcGraph:
    """Parse `src/reporails_cli` once: the import graph (`import_graph.build_graph`) and the registered commands."""
    src = root / SRC_PACKAGE
    files = src_files(root)
    deps: dict[str, set[str]] = {}
    for imp in build_graph(src).imports:
        if imp.runtime:
            deps.setdefault(imp.src_mod, set()).add(imp.target)
    commands: dict[str, str] = {}
    for node in ast.walk(parse_module(root / files[CLI_MAIN])):
        if isinstance(node, ast.ImportFrom) and not node.level and (node.module or "").startswith(CLI_PACKAGE):
            for alias in node.names:
                mod = f"{node.module}.{alias.name}"
                if mod in files and mod != CLI_MAIN:
                    commands.update(dict.fromkeys(command_names(parse_module(root / files[mod])), mod))
    return SrcGraph(files, {mod: frozenset(targets) for mod, targets in deps.items()}, commands)


@dataclass(frozen=True)
class StepReach:
    """What one step definition module, with the behave helpers it imports, reaches in `src`."""

    modules: frozenset[str]  # dotted `reporails_cli` modules imported
    commands: frozenset[str]  # subcommands its string literals launch
    mcp: bool  # starts the MCP server
    launches: bool  # starts `ails`, whatever the subcommand
    unresolved: bool = False  # hands off a step text that resolves to no step definition


def helper_files(root: Path, path: Path, tree: ast.Module) -> list[Path]:
    """The files under `tests/` that `path` imports: relative, `tests.<x>` and bare behave-folder modules."""
    found: list[Path] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom):
            continue
        parts = (node.module or "").split(".") if node.module else []
        bases = [path.parents[node.level - 1]] if node.level else [root / BEHAVE, root]
        for base in bases:
            targets = [base.joinpath(*parts), *(base.joinpath(*parts, alias.name) for alias in node.names)]
            found += [t.with_suffix(".py") for t in targets if t.with_suffix(".py").is_file()]
    return [f for f in found if f != path and f.is_relative_to(root / "tests")]


def defines_launchers(tree: ast.Module) -> bool:
    """Whether a module defines the launch helpers (it owns them, so naming one there is not a launch)."""
    defined = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    defined |= {t.id for n in ast.walk(tree) if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    return bool(defined & (LAUNCH_NAMES | MCP_NAMES))


def launch_literals(tree: ast.Module) -> set[str]:
    """The string constants passed as a call argument or listed in a list or tuple."""
    found: set[str] = set()
    for node in ast.walk(tree):
        items = (
            node.args if isinstance(node, ast.Call) else node.elts if isinstance(node, (ast.List, ast.Tuple)) else []
        )
        found.update(i.value for i in items if isinstance(i, ast.Constant) and isinstance(i.value, str))
    return found


def handoff_text(node: ast.expr | None) -> tuple[str | None, ...] | None:
    """A step text written in the module: a string, or an f-string with None for each hole; else None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return (node.value,)
    if isinstance(node, ast.JoinedStr):
        return tuple(v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else None for v in node.values)
    return None


def step_bodies(root: Path, rel: str) -> list[tuple[Path, ast.Module]]:
    """A step module's parsed body, then the parsed body of each behave helper it imports."""
    path = root / rel
    tree = parse_module(path)
    return [(path, tree), *((h, parse_module(h)) for h in helper_files(root, path, tree))]


def cli_imports(tree: ast.Module, known: set[str]) -> set[str]:
    """The dotted `reporails_cli` modules a module outside the package imports (`import_graph.resolve`)."""
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and not node.level and (node.module or "").startswith(CLI_PACKAGE):
            modules.update(target for target, _ in resolve("", False, node, known))
        elif isinstance(node, ast.Import):
            modules.update(a.name for a in node.names if a.name.split(".")[0] == CLI_PACKAGE)
    return modules


def src_files(root: Path) -> dict[str, str]:
    """Every `src/reporails_cli` module: dotted name -> repo-relative path."""
    src = root / SRC_PACKAGE
    paths = [p for p in sorted(src.rglob("*.py")) if "__pycache__" not in p.parts]
    return {module_name(src, p): p.relative_to(root).as_posix() for p in paths}


class TestImporters:
    """Which pytest test files import each `src/reporails_cli` module directly; read by AST on first use.

    The coverage map records only the lines a test runs, not those a module runs when it is imported (constants,
    `Literal`s, dataclass fields), so a test that imports a module is reached by it whatever the map holds.
    """

    __test__ = False  # not a pytest class, whatever its name

    def __init__(self, root: Path) -> None:
        self._root = root
        self._index: dict[str, frozenset[str]] | None = None

    def of(self, path: str) -> frozenset[str]:
        """The test files under `tests/{unit,integration,smoke}/` that import the module at `path`."""
        if self._index is None:
            self._index = self._build()
        return self._index.get(path, frozenset())

    def _build(self) -> dict[str, frozenset[str]]:
        files = src_files(self._root)
        known = set(files)
        found: dict[str, set[str]] = {}
        for tier in PYTEST_TIERS:
            for test in sorted((self._root / tier).rglob("test_*.py")):
                rel = test.relative_to(self._root).as_posix()
                for mod in cli_imports(parse_module(test), known) & known:
                    found.setdefault(files[mod], set()).add(rel)
        return {path: frozenset(tests) for path, tests in found.items()}


def step_module_reach(root: Path, rel: str, graph: SrcGraph) -> StepReach:
    """The `src` modules, launched subcommands and launch kind a step module reaches, by AST (nothing is run)."""
    modules: set[str] = set()
    commands: set[str] = set()
    mcp = launches = False
    known = set(graph.files)
    path = root / rel
    for file, body in step_bodies(root, rel):
        modules |= cli_imports(body, known)
        if file != path and defines_launchers(body):
            continue
        used = {n.id for n in ast.walk(body) if isinstance(n, ast.Name)}
        literals = launch_literals(body)
        launches |= bool(used & LAUNCH_NAMES)
        mcp |= bool(used & MCP_NAMES) or MCP_SCRIPT in literals
        commands |= literals & set(graph.commands) if used & LAUNCH_NAMES else set()
    return StepReach(frozenset(modules), frozenset(commands), mcp, launches)


def handoff_steps(text: str) -> list[tuple[str, str]] | None:
    """`(step type, step text)` per step line of a handed-off text; None when a line is no step."""
    steps: list[tuple[str, str]] = []
    kind: str | None = None
    in_doc = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith(('"""', "```")):
            in_doc = not in_doc
            continue
        if in_doc or not line or line.startswith(("|", "#")):
            continue
        word, _, rest = line.partition(" ")
        if word in STEP_KEYWORDS:
            kind = STEP_KEYWORDS[word]
        elif word not in CONTINUATIONS or kind is None:
            return None
        steps.append((kind, rest.strip()))
    return steps or None


class StepMatcher(Protocol):
    def match(self, step: str) -> object | None: ...


class StepResolver:
    """The step definition files a handed-off step text runs, matched by behave's own step matcher."""

    def __init__(self, definitions: Iterable[StepDefinition]) -> None:
        self._definitions = tuple(d for d in definitions if d.pattern is not None)
        self._matchers: list[tuple[str, StepMatcher, str]] | None = None
        self._found: dict[tuple[str | None, ...], frozenset[str] | None] = {}

    def files(self, handoff: tuple[str | None, ...]) -> frozenset[str] | None:
        """The definition files every step of `handoff` matches; None when any step matches none."""
        if handoff not in self._found:
            self._found[handoff] = next(
                (found for hole in HOLE_FILLS if (found := self._match(handoff, hole)) is not None), None
            )
        return self._found[handoff]

    def _match(self, handoff: tuple[str | None, ...], hole: str) -> frozenset[str] | None:
        steps = handoff_steps("".join(hole if part is None else part for part in handoff))
        if steps is None:
            return None
        found: set[str] = set()
        for kind, text in steps:
            hits = {
                file
                for step_type, matcher, file in self._matching()
                if step_type in (kind, "step") and matcher.match(text) is not None
            }
            if not hits:
                return None
            found |= hits
        return frozenset(found)

    def _matching(self) -> list[tuple[str, StepMatcher, str]]:
        if self._matchers is None:
            from behave.matchers import ParseMatcher

            self._matchers = [(d.step_type, ParseMatcher(_no_step, d.pattern), d.file) for d in self._definitions]
        return self._matchers


def _no_step(*_args: object, **_kwargs: object) -> None:
    """The function a matcher is built around; matching never calls it."""


def handoff_texts(bodies: Iterable[tuple[Path, ast.Module]]) -> tuple[frozenset[tuple[str | None, ...]], bool]:
    """The step texts the bodies hand off through `context.execute_steps`, and whether one is not written there."""
    texts: set[tuple[str | None, ...]] = set()
    unwritten = False
    for _, body in bodies:
        for node in ast.walk(body):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == HANDOFF:
                text = handoff_text(node.args[0] if node.args else None)
                unwritten |= text is None
                texts.update([text] if text is not None else [])
    return frozenset(texts), unwritten


class Handoffs:
    """Which step modules each step module hands work to through `context.execute_steps`; read by AST on first use.

    A hand-off's text is matched against every step definition the dry run lists (`StepResolver`). A module with a
    hand-off that is not written in the call, or that matches no step definition, has unknown targets (None).
    """

    def __init__(self, root: Path, usage: UsageIndex) -> None:
        self._root = root
        self._usage = usage
        self._resolver: StepResolver | None = None
        self._targets: dict[str, frozenset[str] | None] = {}

    def targets(self, rel: str) -> frozenset[str] | None:
        """The step modules `rel`'s hand-offs run; None when any of them is unknown."""
        if rel not in self._targets:
            self._targets[rel] = self._resolve(rel)
        return self._targets[rel]

    def forward(self, rel: str) -> tuple[frozenset[str], bool]:
        """`rel` and every step module its hand-offs run, followed to the end; and whether one target is unknown."""
        seen, todo, unknown = {rel}, [rel], False
        while todo:
            found = self.targets(todo.pop())
            unknown |= found is None
            todo += sorted((found or frozenset()) - seen)
            seen |= found or frozenset()
        return frozenset(seen), unknown

    def backward(self, rel: str) -> tuple[frozenset[str], frozenset[str]]:
        """`rel` and every step module whose hand-offs, followed to the end, may run a step `rel` defines; and those
        among them with an unknown hand-off target (each may run any step, so it is counted for every steps file)."""
        modules = [m for m in self._usage.all() if (self._root / m).is_file()]
        unknown = frozenset(m for m in modules if self.targets(m) is None)
        reached = {rel} | unknown
        grew = True
        while grew:
            callers = {m for m in modules if m not in reached and (self.targets(m) or frozenset()) & reached}
            reached |= callers
            grew = bool(callers)
        return frozenset(reached), unknown - {rel}

    def _resolve(self, rel: str) -> frozenset[str] | None:
        texts, unwritten = handoff_texts(step_bodies(self._root, rel))
        if unwritten:
            return None
        if self._resolver is None:
            self._resolver = StepResolver(self._usage.definitions())
        found: set[str] = set()
        for text in texts:
            files = self._resolver.files(text)
            if files is None:
                return None
            found |= files
        return frozenset(found)


@dataclass(frozen=True)
class ReachIndex:
    closures: dict[str, frozenset[str]]  # scenario id -> the `src` files its import closure holds
    open_launch: frozenset[str]  # scenarios that launch `ails` with no subcommand to resolve
    open_handoff: frozenset[str]  # scenarios that hand off a step text resolving to no step definition
    step_modules: int
    seconds: float


@dataclass(frozen=True)
class Reached:
    """The scenarios reaching a change, and how many of them are selected for every change, by cause."""

    ids: frozenset[str]
    open_launch: int
    open_handoff: int


class StaticReach:
    """Which scenarios reach which subsystems, derived by AST on first use: no map, no scenario run."""

    def __init__(self, root: Path, usage: UsageIndex, subsystems: Subsystems, handoffs: Handoffs) -> None:
        self._root = root
        self._usage = usage
        self._subsystems = subsystems
        self._handoffs = handoffs
        self._index: ReachIndex | None = None

    def header(self) -> str | None:
        """The one line printed once the reach is built; None while no decision has needed it."""
        built = self._index
        if built is None:
            return None
        counts = f"{len(built.closures)} scenarios, {built.step_modules} step modules"
        return f"static behave reach: {counts}, {built.seconds:.1f}s"

    def reaching(self, names: Iterable[str]) -> Reached:
        """The scenarios reaching any subsystem of `names` for a changed asset, and how many reach every subsystem.

        An open launch or an unresolved hand-off reaches every subsystem, so it is selected for every change.

        A changed asset is no module: it is read by its subsystem's own code, so the shared records of the pure
        ring (`SHARED_LAYERS`) another subsystem's import happens to touch do not count as reaching it.
        """
        if self._index is None:
            self._index = self._derive()
        index = self._index
        wanted, everywhere = frozenset(names), index.open_launch | index.open_handoff

        def reaches(files: Iterable[str]) -> bool:
            return any(
                wanted & set(subsystems_covering(f, self._subsystems)) for f in files if not f.startswith(SHARED_LAYERS)
            )

        ids = frozenset(s for s, files in index.closures.items() if s in everywhere or reaches(files))
        return Reached(ids, len(ids & index.open_launch), len(ids & index.open_handoff))

    def _derive(self) -> ReachIndex:
        started = time.perf_counter()
        graph = load_src_graph(self._root)
        step_files: dict[tuple[str, int], list[str]] = {}
        for steps_file, lines in self._usage.all().items():
            for feature, line in lines:
                step_files.setdefault((feature, line), []).append(steps_file)
        own: dict[str, StepReach] = {}

        def own_reach(rel: str) -> StepReach:
            if rel not in own:
                own[rel] = step_module_reach(self._root, rel, graph)
            return own[rel]

        reaches = {f: handed_reach(f, own_reach, self._handoffs) for f, lines in self._usage.all().items() if lines}
        reached: dict[str, frozenset[str]] = {}
        open_launch: set[str] = set()
        open_handoff: set[str] = set()
        for rel in sorted({feature for feature, _ in step_files}):
            for scenario, steps in scenario_owner().feature_scenarios(self._root / rel):
                uses = [reaches[f] for step in steps for f in step_files.get((rel, step.line), ())]
                asked = {c for step in steps for c in ASKS_AILS.findall(step.name) if c in graph.commands}
                commands = {c for use in uses for c in use.commands} | asked
                seeds = {m for use in uses for m in use.modules} | {graph.commands[c] for c in commands}
                mcp = any(use.mcp for use in uses)
                if mcp:
                    seeds |= {mod for mod, file in graph.files.items() if file.startswith(MCP_FOLDER)}
                sid = f"{rel}:{scenario.line}"
                if any(use.launches for use in uses) and not commands and not mcp:
                    open_launch.add(sid)
                if any(use.unresolved for use in uses):
                    open_handoff.add(sid)
                reached[sid] = frozenset(graph.files[mod] for mod in graph.closure(seeds))
        seconds = time.perf_counter() - started
        return ReachIndex(reached, frozenset(open_launch), frozenset(open_handoff), len(own), seconds)


def handed_reach(rel: str, own_reach: Callable[[str], StepReach], handoffs: Handoffs) -> StepReach:
    """A step module's reach joined with the reach of every step module its hand-offs run, followed to the end.

    A hand-off whose target is unknown marks the result `unresolved`.
    """
    modules, unresolved = handoffs.forward(rel)
    parts = [own_reach(m) for m in sorted(modules)]
    return StepReach(
        frozenset(m for p in parts for m in p.modules),
        frozenset(c for p in parts for c in p.commands),
        any(p.mcp for p in parts),
        any(p.launches for p in parts),
        unresolved=unresolved,
    )


def scenario_owner() -> ModuleType:
    """`behave_parallel.py`, which owns which scenario of a feature holds a line."""
    owner: ModuleType = _load_sibling("behave_parallel")
    return owner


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


def covered_by(path: str, modules: Iterable[str]) -> bool:
    """Whether any module path is `path` or a parent folder of it, by the tag library's own lookup."""
    return bool(subsystems_of(path, {"": tuple(modules)}))


def subsystems_covering(path: str, subsystems: Subsystems) -> tuple[str, ...]:
    return tuple(sorted(subsystems_of(path, subsystems)))


def modules_of(names: Iterable[str], subsystems: Subsystems) -> tuple[str, ...]:
    return tuple(module for name in names for module in subsystems[name])


def ids_reaching(coverage: Coverage, modules: Iterable[str]) -> frozenset[str]:
    """Every id whose rows cover any file under one of the module paths."""
    wanted = tuple(modules)
    return frozenset(i for file, ids in coverage.items() if covered_by(file, wanted) for i in ids)


def pytest_by_subsystem(path: str, names: tuple[str, ...], inp: Inputs) -> Decision:
    """The markers of the subsystems covering `path`; the unit suite when none has a registered marker."""
    markers = frozenset(f"subsys_{name}" for name in names if f"subsys_{name}" in inp.markers)
    if markers:
        return Decision(path, markers=markers)
    reason = "no registered subsys_* marker covers it" if names else "no backbone subsystem covers it"
    return fallback(path, UNIT_SUITE, reason)


def behave_by_subsystem(path: str, names: tuple[str, ...], inp: Inputs) -> Decision:
    """The scenarios the behave map (else the static reach) shows reaching the covering subsystems; all when none."""
    if not names:
        return fallback(path, BEHAVE_ALL, "no backbone subsystem covers it")
    if inp.scenarios is not None:
        return Decision(path, behave=ids_reaching(inp.scenarios, modules_of(names, inp.subsystems)))
    reached = inp.reach.reaching(names)
    if not reached.ids:
        return fallback(path, BEHAVE_ALL, f"behave map absent and no scenario statically reaches {', '.join(names)}")
    notes = [f"{reached.open_launch} {OPEN_LAUNCH_NOTE}"] if reached.open_launch else []
    notes += [f"{reached.open_handoff} {OPEN_HANDOFF_NOTE}"] if reached.open_handoff else []
    return Decision(path, behave=reached.ids, notes=tuple(notes))


def known_or_fallback(path: str, rows: Decision, by_subsystem: Decision) -> Decision:
    """The map rows joined with the subsystem edge; the subsystem's fallback only when there are no rows.

    A fallback stands in for an edge nobody knows; rows are a known edge, so they replace the fallback, never the
    subsystem's own selection.
    """
    if rows.selects and by_subsystem.fallbacks:
        return combine(path, "", rows, replace(by_subsystem, fallbacks=()))
    return combine(path, "", rows, by_subsystem)


def is_shared_layer(path: str) -> bool:
    """A file under the contract, dto or policy folders of the platform core."""
    return path.startswith(SHARED_LAYERS)


def shared_dependents(path: str, inp: Inputs) -> Decision:
    """The subsystems whose modules import a shared-layer file: their markers and scenarios, named in a note."""
    names = inp.dependents.of(path)
    wanted = frozenset(f"subsys_{name}" for name in names)
    note = (
        f"shared layer: also selects the subsystems that import it: {', '.join(names)}"
        if names
        else "shared layer: no subsystem imports it"
    )
    return Decision(path, markers=wanted & inp.markers, behave=inp.tags.scenarios_of(wanted), notes=(note,))


def rule_by_rows_or_subsystem(path: str, inp: Inputs) -> Decision:
    """The map rows of the file; else the marker and scenarios of its backbone subsystems; else reach-all."""
    test_rows = (inp.tests.get(path) if inp.tests is not None else None) or frozenset()
    scenario_rows = (inp.scenarios.get(path) if inp.scenarios is not None else None) or frozenset()
    names = subsystems_covering(path, inp.subsystems)
    if test_rows or scenario_rows:
        rows = Decision(path, pytest=test_rows | inp.importers.of(path), behave=scenario_rows)
        # The rows are the pytest edge; the covering subsystems still add the markers some test carries and
        # their tagged scenarios. A subsystem no test is tagged with adds nothing and no fallback: rows are known.
        registered = [f"subsys_{n}" for n in names if f"subsys_{n}" in inp.markers]
        carried = frozenset(m for m in registered if inp.tags.tagged([m]))
        widened = Decision(path, markers=carried, behave=inp.tags.scenarios_of(f"subsys_{n}" for n in names))
        return combine(path, "3 (map rows)", rows, widened)
    if not names:
        return replace(fallback(path, REACH_ALL, "no module tag or backbone subsystem maps it"), rule=RULE_REACH_ALL)
    wanted = [f"subsys_{name}" for name in names if f"subsys_{name}" in inp.markers]
    if wanted and not inp.tags.tagged(wanted):
        return replace(fallback(path, REACH_ALL, f"no test is tagged {', '.join(wanted)}"), rule=RULE_REACH_ALL)
    scenarios = inp.tags.scenarios_of(f"subsys_{name}" for name in names)
    markers = pytest_by_subsystem(path, names, inp)
    return combine(path, "3 (subsystem marker)", markers, Decision(path, behave=scenarios))


def rule_source_python(path: str, inp: Inputs) -> Decision:
    tests, scenarios = inp.tags.of(path)
    shared = is_shared_layer(path)
    if tests or scenarios:
        tagged = Decision(path, pytest=tests, behave=scenarios)
        if not shared:
            return replace(tagged, rule="1 (module tags)")
        return combine(path, "1 (module tags, shared layer)", tagged, shared_dependents(path, inp))
    if shared:
        dependents = shared_dependents(path, inp)
        if dependents.selects:
            return replace(dependents, rule="2 (shared layer)")
    return rule_by_rows_or_subsystem(path, inp)


def rule_source_asset(path: str, inp: Inputs) -> Decision:
    tests, scenarios = inp.tags.of(path)
    if tests or scenarios:
        return Decision(path, "1 (module tags)", pytest=tests, behave=scenarios)
    names = subsystems_covering(path, inp.subsystems)
    ids = ids_reaching(inp.tests, modules_of(names, inp.subsystems)) if inp.tests is not None else frozenset()
    pytest_part = known_or_fallback(path, Decision(path, pytest=ids), pytest_by_subsystem(path, names, inp))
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


def by_feature(lines: Iterable[tuple[str, int]]) -> dict[str, set[int]]:
    found: dict[str, set[int]] = {}
    for feature, line in lines:
        found.setdefault(feature, set()).add(line)
    return found


def scenarios_using(uses: Iterable[tuple[str, int]], root: Path) -> frozenset[str]:
    """The scenarios holding the given feature step lines; every scenario of its feature holds a background step."""
    owner = scenario_owner()
    return frozenset(
        f"{rel}:{scenario.line}"
        for rel, lines in by_feature(uses).items()
        for scenario in owner.scenarios_holding(root / rel, lines)[0]
    )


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
    """The scenarios using its steps (or every feature when it is deleted), and what the files naming it reach."""
    if (inp.root / path).is_file():
        modules, unknown = inp.handoffs.backward(path)
        uses = [use for module in sorted(modules) for use in inp.usage.uses(module)]
        notes = (f"{len(unknown)} {UNKNOWN_HANDOFF_NOTE}",) if unknown else ()
        own = Decision(path, behave=scenarios_using(uses, inp.root), notes=notes)
    else:
        own = fallback(path, BEHAVE_ALL, "deleted, so the scenarios that used its steps are unknown")
    users = [behave_reach(user, inp, seen) for user in behave_importers(path, inp)]
    return combine(path, "", own, *users)


def helper_reach(path: str, inp: Inputs, seen: set[str]) -> Decision:
    """The feature named after the helper, and what every behave file naming it reaches; all features when neither."""
    feature = f"{BEHAVE}/{Path(path).stem}.feature"
    sibling = [behave_reach(feature, inp, seen)] if (inp.root / feature).is_file() else []
    users = behave_importers(path, inp)
    if not sibling and not users:
        return fallback(path, BEHAVE_ALL, "no feature or behave file names it")
    return combine(path, "", *sibling, *(behave_reach(user, inp, seen) for user in users))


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
    return replace(reached, file=path, rule=behave_rule(path))


def shared_sets(path: str) -> tuple[tuple[str, ...], str]:
    """The named sets a shared file selects (every tier that can read it), and why."""
    if path in SHARED_FILES:
        return SHARED_FILES[path]
    folder = next((f for f in SHARED_FOLDERS if path.startswith(f)), None)
    if folder is not None:
        return SHARED_FOLDERS[folder]
    return TEST_HELPER if is_test_helper(path) else OTHER_TEST_FILE


def is_test_helper(path: str) -> bool:
    """A `tests/<name>.py` module (the package `__init__.py` included): any tier may import it."""
    return path.startswith("tests/") and path.count("/") == 1 and path.endswith(".py") and path != "tests/conftest.py"


def helpers_naming(path: str, inp: Inputs) -> list[str]:
    """`path` and every `tests/<name>.py` helper that names it, or names one that does, followed to the end."""
    found, todo = [path], [path]
    while todo:
        helpers = (f for f in sorted((inp.root / "tests").glob("*.py")) if f.name not in {"conftest.py", "__init__.py"})
        named = [
            rel for rel in named_in(name_pattern(Path(todo.pop()).stem), helpers, inp.root, "") if rel not in found
        ]
        found += named
        todo += named
    return found


def rule_suite_wide(path: str, inp: Inputs) -> Decision:
    names, reason = shared_sets(path)
    parts = [fallback(path, name, reason) for name in names]
    if BEHAVE_ALL not in names and Path(path).name != "__init__.py":
        seen = set(helpers_naming(path, inp))
        parts += [behave_reach(user, inp, seen) for helper in sorted(seen) for user in behave_importers(helper, inp)]
    return combine(path, "9 (shared file)", *parts)


def rule_script(path: str, inp: Inputs) -> Decision:
    """What every code file under `tests/` naming the script selects: a test file itself, a helper or conftest its
    tier's suite, a behave file what it reaches (rules 4 to 9). Fixture data is not code, so it is not read."""
    code = HELPER_SUFFIXES | {".feature"}
    files = (
        f
        for f in sorted((inp.root / "tests").rglob("*"))
        if f.is_file() and f.suffix in code and not f.is_relative_to(inp.root / "tests/fixtures")
    )
    named = named_in(name_pattern(Path(path).stem), files, inp.root, path)
    return combine(path, "11 (script)", *(rule_tests_tree(rel, inp) for rel in named))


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


def rule_tagged_outside_src(path: str, inp: Inputs) -> Decision | None:
    """Rule 1 for a file under a source root beside the package (scripts, git hooks): the tests tagged with it.

    A script keeps rule 11 beside the tagged tests, since the tests that name it also guard it."""
    tests, scenarios = inp.tags.of(path)
    if not (tests or scenarios):
        return None
    tagged = Decision(path, "1 (module tags)", pytest=tests, behave=scenarios)
    if path.startswith("scripts/"):
        return combine(path, "1 (module tags, script)", tagged, rule_script(path, inp))
    return tagged


def rule_for(path: str, inp: Inputs) -> Decision:
    if path.startswith(f"{SRC_PACKAGE}/"):
        return rule_source_python(path, inp) if path.endswith(".py") else rule_source_asset(path, inp)
    outside = [root for root in SOURCE_ROOTS if root not in (SRC_PACKAGE, TESTS_DIR)]
    if path.startswith(tuple(f"{root}/" for root in outside)):
        tagged = rule_tagged_outside_src(path, inp)
        if tagged is not None:
            return tagged
    if path.startswith("tests/"):
        return rule_tests_tree(path, inp)
    if path in SHARED_FILES:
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
    floors: bool = False  # a changed file under `FLOORS_READ`: the architecture floors run

    @property
    def empty(self) -> bool:
        return not (self.pytest or self.markers or self.behave or self.fallbacks or self.floors)


def whole_folders(fallbacks: set[str] | frozenset[str], floors: bool) -> tuple[str, ...]:
    """The pytest folders run whole: those of the selected suite fallbacks, and the floors folder with the leg."""
    folders = tuple(folder for name, folder in SUITE_FOLDERS.items() if name in fallbacks)
    return folders + ((FLOORS_FOLDER,) if floors and UNIT_SUITE not in fallbacks else ())


def live_scenarios(picked: set[str], root: Path) -> set[str]:
    """The `<feature>:<line>` ids whose feature still exists and still has a scenario holding that line."""
    owner = scenario_owner()
    lines = by_feature(
        (rel, int(line)) for rel, _, line in (s.rpartition(":") for s in picked) if line.isdigit() and rel
    )
    live: set[str] = set()
    for rel, wanted in lines.items():
        if (root / rel).is_file():
            live |= {f"{rel}:{n}" for n in wanted - set(owner.scenarios_holding(root / rel, wanted)[1])}
    return live


def narrow_pytest(
    selected: set[str], whole: tuple[str, ...], root: Path, universe: frozenset[str] | None = None
) -> tuple[list[str], list[str]]:
    """The pytest args to run and the notes on what was dropped or widened.

    An id whose test file is gone is dropped, and so is one under a folder that runs `whole`. With `universe`
    (every id collected when the map was built), an id of a live file that is not in it is widened to its test file.
    """
    dropped: list[str] = []
    live = {arg for arg in selected if (root / arg.split("::", 1)[0]).exists()}
    if len(live) != len(selected):
        dropped.append(f"dropped {len(selected) - len(live)} pytest id(s) whose test file no longer exists")
    if universe is not None:
        known = universe | {i.split("[", 1)[0] for i in universe}  # a tagged id names every parametrization
        stale = {arg for arg in live if "::" in arg and arg not in known}
        if stale:
            live = (live - stale) | {arg.split("::", 1)[0] for arg in stale}
            dropped.append(
                f"widened {len(stale)} pytest id(s) missing from the collected tests to their test file; "
                "rebuild with: uv run poe test_map"
            )
    files = {arg for arg in live if "::" not in arg}
    live = {arg for arg in live if "::" not in arg or arg.split("::", 1)[0] not in files}
    live = {arg for arg in live if not covered_by(arg.split("::", 1)[0], whole)}
    return sorted(live), dropped


def narrow_behave(selected: set[str], fallbacks: set[str], root: Path) -> tuple[list[str], list[str]]:
    """The behave selectors to run and the notes on what was dropped."""
    if BEHAVE_ALL in fallbacks:
        return [], []
    whole = {s for s in selected if ":" not in s}
    picked = {s for s in selected if ":" in s and s.split(":", 1)[0] not in whole}
    if not picked:
        return sorted(whole), []
    live = live_scenarios(picked, root)
    gone = len(picked) - len(live)
    notes = [f"dropped {gone} scenario id(s) whose line no scenario holds any more"] if gone else []
    return sorted(whole | live), notes


def reads_floors(file: str) -> bool:
    """Whether the architecture tests read the file: the package, the rule pack, or a top-level `scripts/*.py`."""
    if file.startswith(FLOORS_READ):
        return True
    path = Path(file)
    return path.suffix == ".py" and path.parent.as_posix() == FLOORS_SCRIPTS


def build_plan(decisions: list[Decision], root: Path, universe: frozenset[str] | None = None) -> Plan:
    fallbacks = {name for d in decisions for name, _ in d.fallbacks}
    if REACH_ALL in fallbacks:
        fallbacks |= set(EVERY_SUITE)
    floors = any(reads_floors(d.file) for d in decisions)
    selected = {i for d in decisions for i in d.pytest}
    pytest, pytest_notes = narrow_pytest(selected, whole_folders(fallbacks, floors), root, universe)
    behave, behave_notes = narrow_behave({s for d in decisions for s in d.behave}, fallbacks, root)
    markers = sorted({m for d in decisions for m in d.markers})
    return Plan(
        tuple(decisions),
        tuple(pytest),
        tuple(markers),
        tuple(behave),
        frozenset(fallbacks),
        tuple(pytest_notes + behave_notes),
        floors,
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
    """The commands `run` executes: each whole pytest folder (named suites, the floors leg), the selected ids and
    markers, then behave."""
    whole = whole_folders(plan.fallbacks, plan.floors)
    out = [pytest_command([folder]) for folder in whole]
    if plan.pytest and argfile:
        out.append(pytest_command([ARGFILE], plan.pytest, strict=True))
    if plan.pytest and not argfile:
        out += [pytest_command(chunk, strict=True) for chunk in batched(plan.pytest, CHUNK)]
    folders = [f for f in ("tests/unit", "tests/integration") if f not in whole]
    if plan.markers and folders:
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
    if plan.floors:
        where = "inside the unit-suite fallback" if UNIT_SUITE in plan.fallbacks else f"pytest {FLOORS_FOLDER}"
        lines.append(f"  LEG {FLOORS}: {where} (a changed file under src/, framework/ or scripts/)")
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
    try:
        subsystems = load_backbone_subsystems(ROOT)
    except ValueError as exc:
        raise SelectError(str(exc)) from exc
    usage = UsageIndex(ROOT)
    handoffs = Handoffs(ROOT, usage)
    inp = Inputs(
        ROOT,
        tests,
        scenarios,
        subsystems or {},
        registered_subsystem_markers(ROOT),
        usage,
        handoffs,
        StaticReach(ROOT, usage, subsystems or {}, handoffs),
        TestImporters(ROOT),
        TagIndex(ROOT),
        Dependents(ROOT, subsystems or {}),
    )
    files = changed_files(ROOT, args.base, args.files)
    source = "--files" if args.files is not None else f"git diff {args.base} plus untracked"
    now = time.time()
    header = [
        f"changed files: {len(files)} ({source})",
        map_line("pytest", args.test_map, tests, "test_map", now),
        map_line("behave", args.scenario_map, scenarios, "scenario_map", now),
    ]
    if subsystems is None:
        header.append(f"backbone absent: {BACKBONE_NAME.as_posix()} — subsystem markers unavailable")
    plan = build_plan([decide(path, inp) for path in files], ROOT, collected_ids(args.test_map, tests))
    header += [line] if (line := inp.reach.header()) else []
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
