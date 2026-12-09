"""Core and the formatters get ambient state through `RunContext`; they never read it themselves.

Three rules, pure `ast`, over every `src/reporails_cli/**/*.py` under `core/` except `core/platform/config/` and
`core/platform/adapters/`, and under `formatters/`. No allowlist.

- D1 config import: an import of a name from `reporails_cli.core.platform.config` or one of its submodules, other
  than `RunContext` from `config.run_context`. Every form counts: absolute, relative, `import a.b.c [as x]`, the
  package imported as a name (`from reporails_cli.core.platform import config`), at module level, inside a
  function and under `if TYPE_CHECKING:`. A name imported from the config package itself (`from ...config import
  run_context`) counts, because only the `RunContext` class is the way in.
- D2 run built in core: a call to `RunContext(...)`, by name, through an import alias, or as an attribute
  (`run_context.RunContext(...)`). Entry points build the run and pass it down. A call whose callee is
  `type(<expr>)` or `<expr>.__class__` (`type(run)()`, `run.__class__()`, `type(run.rules())(...)`) builds a new
  instance of a run or a reader from a value in hand and is flagged the same way.
- D3 ambient read: `Path.home` / `Path.cwd` (referenced or called, through `from pathlib import Path [as P]`,
  `pathlib.Path` or an alias of `pathlib`), `os.getcwd` / `os.getcwdb`, any attribute named `expanduser`,
  `os.path.expanduser` / `os.path.expandvars`, `time.time` / `time.time_ns`, `datetime.now` / `utcnow` /
  `today` and `date.today` (through `import datetime [as x]` or `from datetime import datetime, date [as x]`),
  and a wall-clock read through `time.gmtime()`, `time.localtime()`, `time.ctime()`, `time.asctime()` called
  with no argument and `time.strftime(fmt)` with no time argument (a call with a time argument formats a given
  moment and is not read). The classmethod reached through an instance (`Path(".").home()`, `Path(x).cwd()`)
  or through `type(Path(".")).home()` counts, and so does a rebind of an imported name (`P = Path; P.cwd()`,
  `T = time; T.time()`).
  A `from os import getcwd`, `from os.path import expanduser|expandvars` or `from time import time|time_ns`
  is flagged at the import. `time.monotonic` and `time.perf_counter` are not read: they measure a span, not the
  moment.

Why: a value read from the environment, the home folder, Claude Code's settings, the credentials, the rules root
or the wall clock inside core is read by whichever function needs it, spelled its own way and impossible to hold
still in a test. The run reads each once and core receives it. This floor closes what
`test_env_reads_in_config.py` and `test_config_reads_in_config.py` leave open: they check where a variable or a
config file is read, so a subsystem calling a `config/` reader passed both.

Known limits: the scan is by name, per file, with no scope analysis, so a local variable that shadows an imported
alias (`datetime = something_else()`) is judged by its import, and a rebind is followed only as a plain
`X = <name>` assignment. A module reached through `importlib`, `__import__`, `getattr(os, "getcwd")` (string
dispatch) or `from os import *` passes. A path class reached through a call result other than `Path(...)` or
`type(Path(...))` (`make_path().home()`) passes. An instance built through a class reached by another route
(`getattr(x, "__class__")()`, `copy.copy`) passes D2. `from time import gmtime` is read only at a bare
no-argument call of that name. A `RunContext` built through a factory that
core imports from outside the config package passes D2. `pathlib.Path` reached through another module's
re-export (`from mymod import Path`) passes D3, and so does a datetime class passed in as a parameter. An
`expandvars` call is read only through `os.path`, `posixpath` and `ntpath` names; `string.Template` and
`subprocess` environment handling are not read. `import reporails_cli.core.platform as p; p.config.x` reaches
the config package through an attribute chain and passes D1.

The scanner takes the source files and their root, so the planted tests below run the same code on tmp files.
"""

from __future__ import annotations

import ast
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import pytest
from call_shape import module_names

pytestmark = pytest.mark.architecture

ROOT = Path(__file__).resolve().parent.parent.parent.parent
SRC = ROOT / "src" / "reporails_cli"
PACKAGE = "reporails_cli"
CONFIG_PACKAGE = "reporails_cli.core.platform.config"
PLATFORM_PACKAGE = "reporails_cli.core.platform"
RUN_CONTEXT_MODULE = f"{CONFIG_PACKAGE}.run_context"
SCOPE_PREFIXES = ("core/", "formatters/")
EXEMPT_PREFIXES = ("core/platform/config/", "core/platform/adapters/")

_PATH_CLASSES = {"Path", "PosixPath", "WindowsPath"}
_PATH_AMBIENT = {"home", "cwd"}
_OS_AMBIENT = {"getcwd", "getcwdb"}
_OS_PATH_AMBIENT = {"expanduser", "expandvars"}
_TIME_AMBIENT = {"time", "time_ns"}
_DATETIME_AMBIENT = {"now", "utcnow", "today"}
_DATETIME_CLASSES = {"datetime", "date"}
_PATH_MODULES = ("posixpath", "ntpath")
_TIME_NOW_WHEN_BARE = {"gmtime", "localtime", "ctime", "asctime"}


@dataclass(frozen=True)
class Violation:
    """One floor violation: where, which arm and what."""

    rel: str
    line: int
    arm: str
    detail: str

    def __str__(self) -> str:
        return f"{self.rel}:{self.line} {self.arm} {self.detail}"


def _in_scope(rel: str) -> bool:
    return rel.startswith(SCOPE_PREFIXES) and not rel.startswith(EXEMPT_PREFIXES)


def _package_of(rel: str) -> list[str]:
    """The dotted package a file sits in, as parts: `core/mapper/x.py` -> `reporails_cli.core.mapper`."""
    return [PACKAGE, *rel.split("/")[:-1]]


def _from_module(node: ast.ImportFrom, rel: str) -> str:
    """The absolute module a `from` import names, resolving a relative one against the file's package."""
    if node.level == 0:
        return node.module or ""
    package = _package_of(rel)
    base = package[: len(package) - (node.level - 1)]
    return ".".join([*base, *(node.module.split(".") if node.module else [])])


def _is_config(module: str) -> bool:
    return module == CONFIG_PACKAGE or module.startswith(f"{CONFIG_PACKAGE}.")


def _import_violations(tree: ast.Module, rel: str) -> list[Violation]:
    """D1: every import of the config package's names, bar `RunContext` from `run_context`."""
    out: list[Violation] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.extend(
                Violation(rel, node.lineno, "D1", f"imports {alias.name}")
                for alias in node.names
                if _is_config(alias.name)
            )
        elif isinstance(node, ast.ImportFrom):
            module = _from_module(node, rel)
            for alias in node.names:
                if module == PLATFORM_PACKAGE and alias.name == "config":
                    out.append(Violation(rel, node.lineno, "D1", f"imports {module}.config"))
                elif _is_config(module) and not (module == RUN_CONTEXT_MODULE and alias.name == "RunContext"):
                    out.append(Violation(rel, node.lineno, "D1", f"imports {alias.name} from {module}"))
    return out


def _is_type_of_call(func: ast.expr) -> bool:
    """Whether a callee is `type(<expr>)` or `<expr>.__class__`: a call on it builds a new instance."""
    if isinstance(func, ast.Attribute):
        return func.attr == "__class__"
    if not isinstance(func, ast.Call):
        return False
    return isinstance(func.func, ast.Name) and func.func.id == "type" and len(func.args) == 1


def _run_context_calls(tree: ast.Module) -> list[Violation]:
    """D2: a call to `RunContext` (own name, import alias or attribute), or to `type(x)` / `x.__class__`."""
    names = {"RunContext"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names.update(alias.asname for alias in node.names if alias.name == "RunContext" and alias.asname)
    out: list[Violation] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (isinstance(func, ast.Name) and func.id in names) or (
            isinstance(func, ast.Attribute) and func.attr == "RunContext"
        ):
            out.append(Violation("", node.lineno, "D2", "builds RunContext"))
        elif _is_type_of_call(func):
            out.append(Violation("", node.lineno, "D2", "builds an instance through its type"))
    return out


def _from_imported(tree: ast.Module, module: str, wanted: set[str]) -> dict[str, str]:
    """Local name -> imported name, for each `from <module> import <wanted name> [as x]`."""
    found: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == module:
            found.update({alias.asname or alias.name: alias.name for alias in node.names if alias.name in wanted})
    return found


def _os_path_names(tree: ast.Module) -> set[str]:
    """Local names bound to `os.path`, `posixpath` or `ntpath`."""
    names = module_names(tree, "os.path")
    for module in _PATH_MODULES:
        names |= module_names(tree, module)
    names |= set(_from_imported(tree, "os", {"path"}))
    return names


def _is_os_path(node: ast.expr, os_names: set[str], path_names: set[str]) -> bool:
    if isinstance(node, ast.Name):
        return node.id in path_names
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "path"
        and isinstance(node.value, ast.Name)
        and node.value.id in os_names
    )


@dataclass(frozen=True)
class _Names:
    """The local names a file binds the ambient-reading modules and classes to."""

    pathlib: set[str]
    path_classes: set[str]
    os: set[str]
    os_path: set[str]
    time: set[str]
    datetime_modules: set[str]
    datetime_classes: set[str]
    time_functions: set[str]


def _follow_rebinds(tree: ast.Module, groups: list[set[str]], path_group: set[str], pathlib: set[str]) -> None:
    """Add each name bound by `X = <name already in a group>` to that group, until nothing new binds.

    `X = pathlib.Path` adds `X` to `path_group`.
    """
    assigns = [
        (node.targets[0].id, node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
    ]
    changed = True
    while changed:
        changed = False
        for target, value in assigns:
            for group in groups:
                if isinstance(value, ast.Name) and value.id in group and target not in group:
                    group.add(target)
                    changed = True
            if (
                isinstance(value, ast.Attribute)
                and value.attr in _PATH_CLASSES
                and isinstance(value.value, ast.Name)
                and value.value.id in pathlib
                and target not in path_group
            ):
                path_group.add(target)
                changed = True


def _names_of(tree: ast.Module) -> _Names:
    names = _Names(
        pathlib=module_names(tree, "pathlib"),
        path_classes=set(_from_imported(tree, "pathlib", _PATH_CLASSES)),
        os=module_names(tree, "os"),
        os_path=_os_path_names(tree),
        time=module_names(tree, "time"),
        datetime_modules=module_names(tree, "datetime"),
        datetime_classes=set(_from_imported(tree, "datetime", _DATETIME_CLASSES)),
        time_functions=set(_from_imported(tree, "time", _TIME_NOW_WHEN_BARE | {"strftime"})),
    )
    groups = [names.pathlib, names.path_classes, names.os, names.os_path, names.time]
    groups += [names.datetime_modules, names.datetime_classes]
    _follow_rebinds(tree, groups, names.path_classes, names.pathlib)
    return names


def _ambient_import(node: ast.ImportFrom) -> list[str]:
    """The ambient readers a `from` import binds directly (`from time import time`)."""
    banned = {
        "os": _OS_AMBIENT,
        "os.path": _OS_PATH_AMBIENT,
        "posixpath": _OS_PATH_AMBIENT,
        "ntpath": _OS_PATH_AMBIENT,
        "time": _TIME_AMBIENT,
    }.get(node.module or "", set())
    return [f"imports {node.module}.{alias.name}" for alias in node.names if alias.name in banned]


def _is_path_class_ref(owner: ast.expr, names: _Names) -> bool:
    """`Path` as bound by `from pathlib import Path [as P]`, or `<pathlib alias>.Path`."""
    if isinstance(owner, ast.Name):
        return owner.id in names.path_classes
    return (
        isinstance(owner, ast.Attribute)
        and owner.attr in _PATH_CLASSES
        and isinstance(owner.value, ast.Name)
        and owner.value.id in names.pathlib
    )


def _is_path_class(owner: ast.expr, names: _Names) -> bool:
    """A path class, a path instance (`Path(x)`) or the class of one (`type(Path(x))`)."""
    if _is_path_class_ref(owner, names):
        return True
    if not isinstance(owner, ast.Call):
        return False
    if _is_path_class_ref(owner.func, names):
        return True
    return (
        isinstance(owner.func, ast.Name)
        and owner.func.id == "type"
        and len(owner.args) == 1
        and _is_path_class(owner.args[0], names)
    )


def _datetime_class(owner: ast.expr, names: _Names) -> str | None:
    """The name of the `datetime` / `date` class `owner` is, as imported or as `<datetime module>.<class>`."""
    if isinstance(owner, ast.Name) and owner.id in names.datetime_classes:
        return owner.id
    if (
        isinstance(owner, ast.Attribute)
        and owner.attr in _DATETIME_CLASSES
        and isinstance(owner.value, ast.Name)
        and owner.value.id in names.datetime_modules
    ):
        return owner.attr
    return None


def _ambient_attribute(node: ast.Attribute, names: _Names) -> str | None:
    """What the attribute reads when it is an ambient reader, else None."""
    owner, attr = node.value, node.attr
    owner_is_name = isinstance(owner, ast.Name)
    if attr == "expanduser":
        return "reads .expanduser"
    if attr == "expandvars" and _is_os_path(owner, names.os, names.os_path):
        return "reads os.path.expandvars"
    if attr in _PATH_AMBIENT and _is_path_class(owner, names):
        return f"reads Path.{attr}"
    if attr in _OS_AMBIENT and owner_is_name and owner.id in names.os:
        return f"reads os.{attr}"
    if attr in _TIME_AMBIENT and owner_is_name and owner.id in names.time:
        return f"reads time.{attr}"
    cls = _datetime_class(owner, names) if attr in _DATETIME_AMBIENT else None
    return f"reads {cls}.{attr}" if cls else None


def _bare_time_call(node: ast.Call, names: _Names) -> str | None:
    """What a wall-clock call without a time argument reads (`time.gmtime()`, `time.strftime(fmt)`), else None."""
    func = node.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in names.time:
        name = func.attr
    elif isinstance(func, ast.Name) and func.id in names.time_functions:
        name = func.id
    else:
        return None
    given = len(node.args) + len(node.keywords)
    if (name in _TIME_NOW_WHEN_BARE and given == 0) or (name == "strftime" and given == 1):
        return f"reads time.{name}"
    return None


def _ambient_reads(tree: ast.Module) -> list[Violation]:
    """D3: a read of the home folder, the working folder or the wall clock."""
    names = _names_of(tree)
    out: list[Violation] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 0:
            out.extend(Violation("", node.lineno, "D3", detail) for detail in _ambient_import(node))
        elif isinstance(node, ast.Attribute):
            detail = _ambient_attribute(node, names)
            if detail:
                out.append(Violation("", node.lineno, "D3", detail))
        elif isinstance(node, ast.Call):
            detail = _bare_time_call(node, names)
            if detail:
                out.append(Violation("", node.lineno, "D3", detail))
    return out


def run_context_violations(sources: list[Path], root: Path) -> list[Violation]:
    """D1, D2 and D3 over the in-scope files of `sources`."""
    out: list[Violation] = []
    for py in sources:
        rel = py.relative_to(root).as_posix()
        if not _in_scope(rel):
            continue
        tree = ast.parse(py.read_text(encoding="utf-8"))
        found = [*_import_violations(tree, rel), *_run_context_calls(tree), *_ambient_reads(tree)]
        out.extend(Violation(rel, v.line, v.arm, v.detail) for v in found)
    return sorted(out, key=lambda v: (v.rel, v.line, v.arm, v.detail))


def _src_files() -> list[Path]:
    return [p for p in sorted(SRC.rglob("*.py")) if "__pycache__" not in p.parts]


def test_core_and_formatters_read_ambient_state_through_the_run() -> None:
    """D1, D2, D3: no config import, no `RunContext(...)` and no ambient read in core or the formatters."""
    found = run_context_violations(_src_files(), SRC)
    by_arm = Counter(v.arm for v in found)
    counts = ", ".join(f"{arm} {by_arm[arm]}" for arm in sorted(by_arm))
    lines = [f"{len(found)} violation(s) ({counts}): take the value from the RunContext the entry point passes down"]
    lines.extend(f"  {v}" for v in found)
    assert not found, "\n".join(lines)


# ---- planted cases -------------------------------------------------------------------------


def _plant(tmp_path: Path, files: dict[str, str]) -> list[Path]:
    paths = []
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        paths.append(path)
    return paths


def _scan(tmp_path: Path, body: str, name: str = "core/mod.py") -> list[str]:
    return [str(v) for v in run_context_violations(_plant(tmp_path, {name: body}), tmp_path)]


@pytest.mark.parametrize(
    ("name", "body", "detail"),
    [
        (
            "core/mod.py",
            "from reporails_cli.core.platform.config.bootstrap import env_flag\n",
            "core/mod.py:1 D1 imports env_flag from reporails_cli.core.platform.config.bootstrap",
        ),
        (
            "core/mod.py",
            "from reporails_cli.core.platform.config.run_context import RunContext, tier_of\n",
            "core/mod.py:1 D1 imports tier_of from reporails_cli.core.platform.config.run_context",
        ),
        (
            "core/mod.py",
            "from reporails_cli.core.platform.config import config\n",
            "core/mod.py:1 D1 imports config from reporails_cli.core.platform.config",
        ),
        (
            "core/mod.py",
            "from reporails_cli.core.platform.config import run_context\n",
            "core/mod.py:1 D1 imports run_context from reporails_cli.core.platform.config",
        ),
        (
            "core/mod.py",
            "from reporails_cli.core.platform import config\n",
            "core/mod.py:1 D1 imports reporails_cli.core.platform.config",
        ),
        (
            "core/mod.py",
            "from reporails_cli.core.platform import config as cfg\n",
            "core/mod.py:1 D1 imports reporails_cli.core.platform.config",
        ),
        (
            "core/mod.py",
            "import reporails_cli.core.platform.config.bootstrap\n",
            "core/mod.py:1 D1 imports reporails_cli.core.platform.config.bootstrap",
        ),
        (
            "core/mod.py",
            "import reporails_cli.core.platform.config.bootstrap as b\n",
            "core/mod.py:1 D1 imports reporails_cli.core.platform.config.bootstrap",
        ),
        (
            "core/platform/rules/mod.py",
            "from ..config.bootstrap import env_flag\n",
            "core/platform/rules/mod.py:1 D1 imports env_flag from reporails_cli.core.platform.config.bootstrap",
        ),
        (
            "core/platform/rules/mod.py",
            "from .. import config\n",
            "core/platform/rules/mod.py:1 D1 imports reporails_cli.core.platform.config",
        ),
        (
            "core/discovery/mod.py",
            "from ..platform.config.config import get_rules_path\n",
            "core/discovery/mod.py:1 D1 imports get_rules_path from reporails_cli.core.platform.config.config",
        ),
        (
            "core/mod.py",
            "from typing import TYPE_CHECKING\n\nif TYPE_CHECKING:\n"
            "    from reporails_cli.core.platform.config.claude_settings import ClaudeSettings\n",
            "core/mod.py:4 D1 imports ClaudeSettings from reporails_cli.core.platform.config.claude_settings",
        ),
        (
            "core/mod.py",
            "def f():\n    from reporails_cli.core.platform.config.bootstrap import get_reporails_home\n",
            "core/mod.py:2 D1 imports get_reporails_home from reporails_cli.core.platform.config.bootstrap",
        ),
        (
            "formatters/mod.py",
            "from reporails_cli.core.platform.config.bootstrap import env_flag\n",
            "formatters/mod.py:1 D1 imports env_flag from reporails_cli.core.platform.config.bootstrap",
        ),
    ],
)
def test_d1_config_import_fires(tmp_path: Path, name: str, body: str, detail: str) -> None:
    """Each way of importing from the config package, bar the `RunContext` type, is flagged with its site."""
    assert _scan(tmp_path, body, name) == [detail]


@pytest.mark.parametrize(
    ("body", "detail"),
    [
        (
            "from reporails_cli.core.platform.config.run_context import RunContext\nRunContext()\n",
            "core/mod.py:2 D2 builds RunContext",
        ),
        (
            "from reporails_cli.core.platform.config.run_context import RunContext as RC\nRC(None)\n",
            "core/mod.py:2 D2 builds RunContext",
        ),
        (
            "import reporails_cli.core.platform.config.run_context as rc\nrc.RunContext()\n",
            "core/mod.py:2 D2 builds RunContext",
        ),
    ],
)
def test_d2_run_built_in_core_fires(tmp_path: Path, body: str, detail: str) -> None:
    """Calling `RunContext` by name, alias or attribute is flagged at the call."""
    assert detail in _scan(tmp_path, body)


@pytest.mark.parametrize(
    "body",
    [
        "def f(run):\n    return type(run)()\n",
        "def f(run):\n    return run.__class__()\n",
        "from pathlib import Path\n\ndef f(run):\n    return type(run.rules())(lambda: Path('/elsewhere')).configs()\n",
        "def f(run):\n    return type(run._settings)().global_config()\n",
        "def f(run):\n    return run.rules().__class__(None)\n",
    ],
)
def test_d2_run_or_reader_built_through_its_type_fires(tmp_path: Path, body: str) -> None:
    """A call whose callee is `type(<expr>)` or `<expr>.__class__` builds a new instance and is flagged."""
    assert [v.split(" ", 1)[1] for v in _scan(tmp_path, body)] == ["D2 builds an instance through its type"]


@pytest.mark.parametrize(
    "body",
    [
        "def f(x):\n    return type(x) is int\n",
        "def f(x, y):\n    return isinstance(x, type(y))\n",
        "def f(x):\n    return x.__class__.__name__\n",
        "def f(x):\n    return type(x).__name__\n",
        "def f(x):\n    return type(x) == dict\n",
    ],
)
def test_d2_type_inspection_without_a_call_is_quiet(tmp_path: Path, body: str) -> None:
    """Reading a value's type or class name, or comparing it, builds nothing and passes."""
    assert _scan(tmp_path, body) == []


@pytest.mark.parametrize(
    ("body", "detail"),
    [
        ("from pathlib import Path\nx = Path.home()\n", "core/mod.py:2 D3 reads Path.home"),
        ("from pathlib import Path\nx = Path.cwd\n", "core/mod.py:2 D3 reads Path.cwd"),
        ("from pathlib import Path as P\nx = P.home()\n", "core/mod.py:2 D3 reads Path.home"),
        ("import pathlib\nx = pathlib.Path.home()\n", "core/mod.py:2 D3 reads Path.home"),
        ("import pathlib as pl\nx = pl.Path.cwd()\n", "core/mod.py:2 D3 reads Path.cwd"),
        ("import os\nx = os.getcwd()\n", "core/mod.py:2 D3 reads os.getcwd"),
        ("import os as o\nx = o.getcwd\n", "core/mod.py:2 D3 reads os.getcwd"),
        ("from os import getcwd\n", "core/mod.py:1 D3 imports os.getcwd"),
        ("from pathlib import Path\nx = Path('~/a').expanduser()\n", "core/mod.py:2 D3 reads .expanduser"),
        ("x = something.expanduser\n", "core/mod.py:1 D3 reads .expanduser"),
        ("import os\nx = os.path.expanduser('~')\n", "core/mod.py:2 D3 reads .expanduser"),
        ("import os\nx = os.path.expandvars('$A')\n", "core/mod.py:2 D3 reads os.path.expandvars"),
        ("import os.path as osp\nx = osp.expandvars('$A')\n", "core/mod.py:2 D3 reads os.path.expandvars"),
        ("from os import path\nx = path.expandvars('$A')\n", "core/mod.py:2 D3 reads os.path.expandvars"),
        ("from os.path import expandvars\n", "core/mod.py:1 D3 imports os.path.expandvars"),
        ("import time\nx = time.time()\n", "core/mod.py:2 D3 reads time.time"),
        ("import time as t\nx = t.time()\n", "core/mod.py:2 D3 reads time.time"),
        ("import time\nx = time.time_ns\n", "core/mod.py:2 D3 reads time.time_ns"),
        ("from time import time\n", "core/mod.py:1 D3 imports time.time"),
        ("import datetime\nx = datetime.datetime.now()\n", "core/mod.py:2 D3 reads datetime.now"),
        ("import datetime as dt\nx = dt.datetime.utcnow()\n", "core/mod.py:2 D3 reads datetime.utcnow"),
        ("import datetime\nx = datetime.date.today()\n", "core/mod.py:2 D3 reads date.today"),
        ("from datetime import datetime\nx = datetime.now(None)\n", "core/mod.py:2 D3 reads datetime.now"),
        ("from datetime import datetime as D\nx = D.now\n", "core/mod.py:2 D3 reads D.now"),
        ("from datetime import date\nx = date.today()\n", "core/mod.py:2 D3 reads date.today"),
        ("from pathlib import Path\nx = Path('.').home()\n", "core/mod.py:2 D3 reads Path.home"),
        ("from pathlib import Path\nx = Path(y).cwd()\n", "core/mod.py:2 D3 reads Path.cwd"),
        ("import pathlib\nx = pathlib.Path('.').home()\n", "core/mod.py:2 D3 reads Path.home"),
        ("from pathlib import Path\nx = type(Path('.')).home()\n", "core/mod.py:2 D3 reads Path.home"),
        ("from pathlib import Path\nP = Path\nx = P.cwd()\n", "core/mod.py:3 D3 reads Path.cwd"),
        ("import pathlib\nP = pathlib.Path\nx = P.home()\n", "core/mod.py:3 D3 reads Path.home"),
        ("import time\nT = time\nx = T.time()\n", "core/mod.py:3 D3 reads time.time"),
        ("import time\nT = time\nU = T\nx = U.time()\n", "core/mod.py:4 D3 reads time.time"),
        ("import os\no = os\nx = o.getcwd()\n", "core/mod.py:3 D3 reads os.getcwd"),
        ("import time\nx = time.gmtime()\n", "core/mod.py:2 D3 reads time.gmtime"),
        ("import time\nx = time.localtime()\n", "core/mod.py:2 D3 reads time.localtime"),
        ("import time as t\nx = t.ctime()\n", "core/mod.py:2 D3 reads time.ctime"),
        ("import time\nx = time.asctime()\n", "core/mod.py:2 D3 reads time.asctime"),
        ("import time\nx = time.strftime('%Y')\n", "core/mod.py:2 D3 reads time.strftime"),
        ("from time import gmtime\nx = gmtime()\n", "core/mod.py:2 D3 reads time.gmtime"),
    ],
)
def test_d3_ambient_read_fires(tmp_path: Path, body: str, detail: str) -> None:
    """Each way of reading the home folder, the working folder or the wall clock is flagged with its site."""
    assert _scan(tmp_path, body) == [detail]


@pytest.mark.parametrize(
    ("name", "body"),
    [
        (
            "core/mod.py",
            "from reporails_cli.core.platform.config.run_context import RunContext\n\ndef f(run: RunContext): ...\n",
        ),
        (
            "core/mod.py",
            "from typing import TYPE_CHECKING\n\nif TYPE_CHECKING:\n"
            "    from reporails_cli.core.platform.config.run_context import RunContext\n",
        ),
        ("core/mod.py", "import time\nx = time.monotonic()\ny = time.perf_counter()\n"),
        ("core/mod.py", "def now():\n    return 1\n\nx = now()\n"),
        (
            "core/mod.py",
            "from datetime import datetime\nx = datetime(2020, 1, 1)\ny = datetime.fromisoformat('2020-01-01')\n",
        ),
        ("core/mod.py", "from pathlib import Path\nx = Path('a') / 'b'\n"),
        ("core/mod.py", "import time\nx = time.gmtime(secs)\ny = time.localtime(secs)\nz = time.ctime(secs)\n"),
        ("core/mod.py", "import time\nx = time.strftime('%Y', moment)\ny = time.asctime(moment)\n"),
        ("core/mod.py", "from time import gmtime\nx = gmtime(secs)\n"),
        ("core/mod.py", "def f(run):\n    return run.home()\n"),
        ("core/mod.py", "class A:\n    home = 1\n\nx = A().home\ny = A().cwd\n"),
        ("core/mod.py", "from pathlib import Path\nx = Path('a').parent\nP = Path\ny = P('b').name\n"),
        ("core/mod.py", "import time\nT = time\nx = T.monotonic()\ny = T.perf_counter()\n"),
        ("core/mod.py", "import os\nx = os.path.join('a', 'b')\n"),
        ("core/mod.py", "now = 1\nx = now.real\ntime = 2\ny = time.real\n"),
        ("core/mod.py", "from reporails_cli.core.platform.dto.run import HomePaths\n"),
        ("core/platform/config/mod.py", "from pathlib import Path\nimport time\nx = Path.home()\ny = time.time()\n"),
        (
            "core/platform/config/mod.py",
            "from reporails_cli.core.platform.config.run_context import RunContext\nRunContext()\n",
        ),
        ("core/platform/adapters/mod.py", "from reporails_cli.core.platform.config.bootstrap import env_flag\n"),
        (
            "interfaces/mod.py",
            "from reporails_cli.core.platform.config.bootstrap import env_flag\nimport time\ntime.time()\n",
        ),
    ],
)
def test_clean_shapes_and_exempt_folders_are_quiet(tmp_path: Path, name: str, body: str) -> None:
    """The `RunContext` type import, span clocks, a local `now`, unrelated attributes, the config and adapters folders
    and the outer layers pass."""
    assert _scan(tmp_path, body, name) == []
