"""Read the tags a pytest test or a behave scenario carries.

One reader for the maintainer scripts. A tag record holds the test's lane, its subsystems and the
repo-relative source paths it guards (its modules), with the levels a test inherits already unioned:

- pytest: `@pytest.mark.<lane>`, `@pytest.mark.subsys_<name>`, `@pytest.mark.module("<path>", ...)`,
  on the function, on an enclosing class (decorator or `pytestmark`) and in the module `pytestmark`.
- behave: `@<lane>`, `@subsys_<name>`, `@module:<path>` on the scenario and on its feature.

A record is keyed `path::[Class::]func` (pytest) or `feature_path:line` (behave).
"""

from __future__ import annotations

import ast
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT_NAME = "pyproject.toml"
BACKBONE_NAME = Path(".ails") / "backbone.yml"

LANE_MARKERS = frozenset({"unit", "integration", "e2e", "smoke", "architecture", "contract"})
# Lanes whose tests are cross-cutting by definition: no subsystem or module is required of them.
EXEMPT_LANES = frozenset({"architecture", "contract"})
# A scenario's lane is one of these; `@regression`, `@browser` and `@page` are purpose, cost and area tags.
BEHAVE_LANES = frozenset({"e2e", "integration"})
SUBSYS_PREFIX = "subsys_"
MODULE_MARKER = "module"
BEHAVE_MODULE_PREFIX = "module:"

SRC_PACKAGE = "src/reporails_cli"
# Folders a `module` tag may point into: the package, the maintainer scripts, the git hooks and the test helpers.
HOOKS_DIR = ".githooks"
TESTS_DIR = "tests"
SOURCE_ROOTS = (SRC_PACKAGE, "scripts", HOOKS_DIR, TESTS_DIR)
# Suffixes of the source files real `module` tags name; a git hook under `HOOKS_DIR` has none.
SOURCE_SUFFIXES = frozenset({".py", ".js", ".css", ".html", ".sh"})
BEHAVE_STEPS_DIR = "tests/behave/steps"
PLATFORM_LAYERS = frozenset(
    {"contract", "dto", "policy", "adapters", "runtime", "rules", "config", "observability", "utils"}
)
TOP_LAYERS = frozenset({"interfaces", "formatters", "bundled"})
CORE_LAYER = "core"
# Platform folders every subsystem shares: a change in one reaches each subsystem that imports it.
SHARED_LAYER_NAMES = ("contract", "dto", "policy")
SHARED_LAYERS = tuple(f"{SRC_PACKAGE}/{CORE_LAYER}/platform/{name}/" for name in SHARED_LAYER_NAMES)
# Layers are derived from `module` tags and applied as `layer_<name>` marks at collection; never hand-written.
LAYER_PREFIX = "layer_"
LAYER_MARKERS = frozenset(f"{LAYER_PREFIX}{name}" for name in PLATFORM_LAYERS | TOP_LAYERS | {CORE_LAYER})


@dataclass(frozen=True)
class TagRecord:
    """The tags of one pytest function or behave scenario."""

    key: str
    path: str
    line: int
    markers: frozenset[str]
    modules: frozenset[str]
    lane_names: frozenset[str] = LANE_MARKERS
    # `(line, name)` of each lane / `module` / `subsys_*` mark set inside one `pytest.param(...)` case; never counted.
    case_marks: tuple[tuple[int, str], ...] = ()

    @property
    def lanes(self) -> frozenset[str]:
        return self.markers & self.lane_names

    @property
    def subsystems(self) -> frozenset[str]:
        return frozenset(m for m in self.markers if m.startswith(SUBSYS_PREFIX))

    @property
    def exempt(self) -> bool:
        return bool(self.lanes & EXEMPT_LANES)

    @property
    def layers(self) -> frozenset[str]:
        return layers_of(self.modules)


@dataclass(frozen=True)
class _Marks:
    names: frozenset[str] = frozenset()
    modules: frozenset[str] = frozenset()
    case_marks: tuple[tuple[int, str], ...] = ()

    def __or__(self, other: _Marks) -> _Marks:
        case_marks = tuple(dict.fromkeys(self.case_marks + other.case_marks))
        return _Marks(self.names | other.names, self.modules | other.modules, case_marks)


def _mark_name(node: ast.AST) -> str | None:
    """`name` for `pytest.mark.<name>` or `mark.<name>`, else None."""
    if not isinstance(node, ast.Attribute):
        return None
    value = node.value
    is_pytest_mark = (
        isinstance(value, ast.Attribute)
        and isinstance(value.value, ast.Name)
        and value.value.id == "pytest"
        and value.attr == "mark"
    )
    if is_pytest_mark or (isinstance(value, ast.Name) and value.id == "mark"):
        return node.attr
    return None


def _is_param_call(node: ast.AST) -> bool:
    """Whether `node` is a `pytest.param(...)` call, which sets marks on one case only."""
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "param"
    return (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id == "pytest"
        and func.attr == "param"
    )


def _marks_in(expr: ast.AST) -> _Marks:
    """Marker names, and the string arguments of `module(...)` calls, found anywhere inside `expr`.

    A lane, `module` or `subsys_*` mark inside a `pytest.param(...)` call tags one case, not the test: it is
    recorded in `case_marks` and left out of the names and modules."""
    in_case = {id(sub) for node in ast.walk(expr) if _is_param_call(node) for sub in ast.walk(node)}
    names: set[str] = set()
    modules: set[str] = set()
    case_marks: list[tuple[int, str]] = []
    for node in ast.walk(expr):
        name = _mark_name(node)
        scoped = name is not None and (name == MODULE_MARKER or name.startswith(SUBSYS_PREFIX) or name in LANE_MARKERS)
        if name and scoped and isinstance(node, ast.Attribute) and id(node) in in_case:
            case_marks.append((node.lineno, name))
            continue
        if name:
            names.add(name)
        if isinstance(node, ast.Call) and _mark_name(node.func) == MODULE_MARKER and id(node) not in in_case:
            modules.update(a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str))
    return _Marks(frozenset(names), frozenset(modules), tuple(dict.fromkeys(case_marks)))


def _decorator_marks(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> _Marks:
    out = _Marks()
    for dec in node.decorator_list:
        out |= _marks_in(dec)
    return out


def _pytestmark(body: list[ast.stmt]) -> _Marks:
    """Marks set by a `pytestmark = ...` assignment in a module or class body."""
    out = _Marks()
    for stmt in body:
        if isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in stmt.targets):
            out |= _marks_in(stmt.value)
    return out


PytestTest = tuple[ast.FunctionDef | ast.AsyncFunctionDef, TagRecord]


def _collect(body: list[ast.stmt], inherited: _Marks, rel: str, prefix: str) -> list[PytestTest]:
    out: list[PytestTest] = []
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            marks = inherited | _decorator_marks(node)
            record = TagRecord(
                f"{rel}::{prefix}{node.name}", rel, node.lineno, marks.names, marks.modules, case_marks=marks.case_marks
            )
            out.append((node, record))
        elif isinstance(node, ast.ClassDef):
            marks = inherited | _decorator_marks(node) | _pytestmark(node.body)
            out.extend(_collect(node.body, marks, rel, f"{prefix}{node.name}::"))
    return out


def pytest_tests(tree: ast.Module, rel: str) -> list[PytestTest]:
    """Every `test_*` function of a parsed module (class members included) with its unioned tags."""
    return _collect(tree.body, _pytestmark(tree.body), rel, "")


def pytest_records(path: Path, root: Path = ROOT) -> list[TagRecord]:
    """Tag records of one pytest file; raises `SyntaxError` / `UnicodeDecodeError` on an unreadable file."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [record for _, record in pytest_tests(tree, path.relative_to(root).as_posix())]


def behave_records(path: Path, root: Path = ROOT) -> list[TagRecord]:
    """Tag records of one `.feature` file, one per scenario or outline, feature tags inherited.

    Raises `behave.parser.ParserError` on a file that does not parse."""
    from behave.parser import parse_file

    rel = path.relative_to(root).as_posix()
    feature = parse_file(str(path))
    out: list[TagRecord] = []

    def visit(items: list[object]) -> None:
        for item in items:
            nested = getattr(item, "run_items", None)
            if nested is not None:
                visit(list(nested))
                continue
            tags = [str(t) for t in getattr(item, "effective_tags", [])]
            modules = frozenset(t[len(BEHAVE_MODULE_PREFIX) :] for t in tags if t.startswith(BEHAVE_MODULE_PREFIX))
            markers = frozenset(t for t in tags if not t.startswith(BEHAVE_MODULE_PREFIX))
            line = int(getattr(item, "line", 0))
            out.append(TagRecord(f"{rel}:{line}", rel, line, markers, modules, BEHAVE_LANES))

    visit(list(feature.run_items))
    return out


def pytest_files(root: Path = ROOT) -> list[Path]:
    """The pytest files under `tests/`."""
    return [p for p in sorted((root / "tests").rglob("test_*.py")) if "__pycache__" not in p.parts]


def feature_files(root: Path = ROOT) -> list[Path]:
    """The behave feature files under `tests/`."""
    return sorted((root / "tests").rglob("*.feature"))


def git_ignored(paths: list[Path], root: Path = ROOT) -> frozenset[Path]:
    """The `paths` git ignores in the repository whose top folder is `root`; a tracked file is never ignored.

    Empty when `root` is not the top of a git work tree, such as an exported copy: such a copy holds no
    ignored file, and a repository in a folder above it never decides what the copy ignores."""
    top = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=False
    )
    if top.returncode != 0 or Path(top.stdout.strip()).resolve() != root.resolve():
        return frozenset()
    by_name = {path.relative_to(root).as_posix(): path for path in paths}
    found = subprocess.run(
        ["git", "-C", str(root), "check-ignore", "-z", "--stdin"],
        input="\0".join(by_name),
        capture_output=True,
        text=True,
        check=False,
    )
    if found.returncode not in (0, 1):  # 1: none of the paths is ignored
        raise RuntimeError(f"git check-ignore: {found.stderr.strip() or f'exit {found.returncode}'}")
    return frozenset(by_name[name] for name in found.stdout.split("\0") if name in by_name)


def all_records(root: Path = ROOT) -> list[TagRecord]:
    """Tag records of every pytest file and feature file under `tests/`; a file that does not parse is left out."""
    out: list[TagRecord] = []
    for path in pytest_files(root):
        try:
            out.extend(pytest_records(path, root))
        except (SyntaxError, UnicodeDecodeError):
            continue
    for feature in feature_files(root):
        try:
            out.extend(behave_records(feature, root))
        except Exception:  # behave's parser raises its own error types on a bad file
            continue
    return out


def _registered_marker_names(root: Path) -> frozenset[str]:
    """Every marker name `pyproject.toml` registers; empty when the file is absent."""
    path = root / PYPROJECT_NAME
    if not path.exists():
        return frozenset()
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    raw = data.get("tool", {}).get("pytest", {}).get("ini_options", {}).get("markers", [])
    return frozenset(entry.split(":", 1)[0].strip() for entry in raw if isinstance(entry, str))


def registered_subsystem_markers(root: Path = ROOT) -> frozenset[str]:
    """The `subsys_*` markers `pyproject.toml` registers; empty when the file is absent."""
    return frozenset(n for n in _registered_marker_names(root) if n.startswith(SUBSYS_PREFIX))


def registered_layer_markers(root: Path = ROOT) -> frozenset[str]:
    """The `layer_*` markers `pyproject.toml` registers; empty when the file is absent."""
    return frozenset(n for n in _registered_marker_names(root) if n.startswith(LAYER_PREFIX))


def _is_test_file(module: str) -> bool:
    """Whether a path under `tests/` is a test, a conftest, a feature file or a behave step module.

    Maintainer scripts such as `scripts/test_select.py` are source, so only `tests/` is judged by name."""
    path = Path(module)
    if not module.startswith("tests/"):
        return False
    return (
        (path.suffix == ".py" and (path.name.startswith("test_") or path.stem.endswith("_test")))
        or path.name == "conftest.py"
        or path.suffix == ".feature"
        or module.startswith(f"{BEHAVE_STEPS_DIR}/")
    )


def module_root_gap(module: str) -> str | None:
    """Why a module path is not a source file under `SOURCE_ROOTS`, or None when it is."""
    path = Path(module)
    if not any(module.startswith(f"{root}/") for root in SOURCE_ROOTS) or ".." in path.parts:
        return f"module path is not a source file under {', '.join(SOURCE_ROOTS)}: {module}"
    if _is_test_file(module):
        return f"a test file is not a module; tag the source it checks: {module}"
    if path.suffix not in SOURCE_SUFFIXES and not (module.startswith(f"{HOOKS_DIR}/") and not path.suffix):
        return f"module path is not a source file ({', '.join(sorted(SOURCE_SUFFIXES))}, or a git hook): {module}"
    return None


def load_backbone_subsystems(root: Path = ROOT) -> dict[str, tuple[str, ...]] | None:
    """`{name: module paths}` from the backbone's `subsystems:` block; None when the file is absent.

    Raises `ValueError` on an unreadable or malformed backbone."""
    path = root / BACKBONE_NAME
    try:
        data: object = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"{path}: unreadable ({exc})") from exc
    block = data.get("subsystems") if isinstance(data, dict) else None
    if not isinstance(block, dict):
        raise ValueError(f"{path}: no `subsystems:` block")
    out: dict[str, tuple[str, ...]] = {}
    for name, entry in block.items():
        modules = entry.get("modules") if isinstance(entry, dict) else None
        if not isinstance(modules, list) or not all(isinstance(m, str) for m in modules):
            raise ValueError(f"{path}: subsystem {name!r} has no `modules:` list of paths")
        out[str(name)] = tuple(modules)
    return out


def subsystems_of(path: str, subsystems: dict[str, tuple[str, ...]]) -> frozenset[str]:
    """Names of the backbone subsystems covering `path`: a module path equals it or is a parent folder of it."""
    return frozenset(
        name
        for name, modules in subsystems.items()
        if any(path == m or path.startswith(m.rstrip("/") + "/") for m in modules)
    )


def derived_subsystem_markers(
    modules: frozenset[str], subsystems: dict[str, tuple[str, ...]], registered: frozenset[str]
) -> frozenset[str]:
    """The registered `subsys_*` markers of the subsystems covering any of `modules`."""
    names: set[str] = set()
    for module in modules:
        names |= subsystems_of(module, subsystems)
    return frozenset(f"{SUBSYS_PREFIX}{n}" for n in names) & registered


def layers_of(modules: frozenset[str] | set[str]) -> frozenset[str]:
    """The hexagonal layers the module paths sit in; paths outside the package have none."""
    layers: set[str] = set()
    for module in modules:
        if not module.startswith(f"{SRC_PACKAGE}/"):
            continue
        parts = module.removeprefix(f"{SRC_PACKAGE}/").split("/")
        if parts[0] == "core":
            sub = parts[2] if parts[1:2] == ["platform"] and len(parts) > 2 else ""
            layers.add(sub if sub in PLATFORM_LAYERS else CORE_LAYER)
        elif parts[0] in TOP_LAYERS:
            layers.add(parts[0])
    return frozenset(layers)


def source_modules(root: Path = ROOT) -> list[str]:
    """Repo-relative paths of every source file under the declared roots a test must tag.

    `tests/` is left out: its helper modules are taggable, not required. Package markers are left out."""
    found: list[str] = []
    for source_root in SOURCE_ROOTS:
        if source_root == TESTS_DIR:
            continue
        for path in (root / source_root).rglob("*"):
            rel = path.relative_to(root).as_posix()
            listed = path.is_file() and path.name != "__init__.py" and "__pycache__" not in path.parts
            if listed and module_root_gap(rel) is None:
                found.append(rel)
    return sorted(found)
