#!/usr/bin/env python3
"""Call-shape analysis of `src/reporails_cli`: the one owner of the typed mypy build, the traversal over it,
the parameter classifier and the project-file I/O owner table.

Three consumers share it:

- the per-subsystem table this script prints: object-typed parameters by kind (used / passed on / one
  field / unused) and the movable-core count;
- the reach floor (`tests/unit/architecture/test_src_reached_outside_tests.py`), which reads the typed
  facts of the build;
- the one-field-leaf floor (`tests/unit/architecture/test_core_leaves_take_values.py`).

Usage: `uv run python scripts/call_shape.py [<repo root>]`.

A parameter is selected for the table by its annotation name (a capitalised name outside `SKIP`); the
floor selects by the declared type mypy resolves. Both classify the references to a parameter with the same
`ast` classifier (`param_uses`). Mypy is compiled, so its visitors are never subclassed and references are
never joined to mypy by position; a function's parameter types come from its `FuncDef`, matched to the `ast`
function by module, qualified name and line.
"""

from __future__ import annotations

import ast
import contextlib
import sys
import threading
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path

import import_graph as ig
from mypy import build
from mypy.build import State
from mypy.main import RECURSION_LIMIT, process_options
from mypy.nodes import (
    FUNC_NO_INFO,
    ClassDef,
    Decorator,
    Expression,
    FuncDef,
    MemberExpr,
    Node,
    OverloadedFuncDef,
    TypeInfo,
)
from mypy.traverser import NameAndMemberCollector
from mypy.types import (
    AnyType,
    CallableType,
    Instance,
    Overloaded,
    TupleType,
    Type,
    TypeAliasType,
    TypeType,
    UnionType,
    get_proper_type,
)

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "reporails_cli"
CACHE_DIR = "core/cache/"
BUILD_STACK_BYTES = 64 * 1024 * 1024

Context = tuple[str, str]
Position = tuple[int, int, int | None, int | None]
MODULE_BODY = "<module>"

# "<path under core/>" -> "<the file family it owns>"
FILE_OWNERS: dict[str, str] = {
    "discovery/walk.py": "listing the project tree: walks, globs, directory entries",
    "platform/utils/file_read.py": "a file's text, bytes or head",
    "platform/utils/utils.py": "JSON written atomically",
    "heal/file_io.py": "heal's reads and writes of project files",
    "heal/record.py": "heal records",
    "cache/removal.py": "the global cache folder",
    "mapper/map_cache.py": "map cache files",
    "mapper/full_map_cache.py": "full map cache files",
    "mapper/graph_hash.py": "graph hash files",
    "mapper/serialize.py": "map files",
    "mapper/model_fetch.py": "the model set on disk: staging, swap, locks",
    "mapper/daemon.py": "the daemon's runtime files: pid, lock, socket path",
    "eventbus/store.py": "session logs",
    "eventbus/tail.py": "session logs",
    "eventbus/session_lookup.py": "transcripts",
    "eventbus/transcript.py": "transcripts",
    "xray/pages.py": "page records",
    "platform/config/agent_config_reader.py": "the bundled agent config files",
    "platform/config/credentials.py": "credentials",
    "platform/config/claude_settings.py": "Claude Code settings",
    "platform/rules/registry.py": "the rules tree",
    "platform/rules/rules_query.py": "the rules tree",
    "classify/stopwords_sync.py": "rule word-list files",
    "lint/rule_scaffold.py": "new rule folders",
    "lint/harness.py": "the `ails test` fixture workspace",
    "install/self_update.py": "installed distribution metadata",
    "platform/utils/version.py": "installed distribution metadata",
}


# ---- the direct file I/O detector (ast only) -----------------------------------------------

_CONTENT_ATTRS = {"open", "read_text", "read_bytes", "write_text", "write_bytes"}
_TREE_ATTRS = {"mkdir", "unlink", "rmdir", "touch", "rename", "symlink_to", "hardlink_to", "chmod"}
_LISTING_ATTRS = {"iterdir", "glob", "rglob", "walk"}
_IO_ATTRS = _CONTENT_ATTRS | _TREE_ATTRS | _LISTING_ATTRS
_PATH_CLASSES = {"Path", "PurePath", "PosixPath", "WindowsPath"}
# Attribute names that are a filesystem method on any object; `open`, `glob`, `walk` and `replace` are
# also plain data or str attributes, so they count as a reference only on a `Path` class.
_UNAMBIGUOUS_ATTRS = _IO_ATTRS - {"open", "glob", "walk"}
_OS_CONTENT = {"open", "read", "write", "fdopen"}
_OS_TREE = {
    "replace", "rename", "remove", "unlink", "mkdir", "makedirs", "rmdir", "link", "symlink",
    "chmod", "fchmod", "utime", "truncate", "removedirs",
}  # fmt: skip
_OS_LISTING = {"scandir", "listdir", "walk", "fwalk"}
_MODULE_FUNCS: dict[str, set[str] | None] = {  # None = every function of the module
    "os": _OS_CONTENT | _OS_TREE | _OS_LISTING,
    "io": {"open", "FileIO", "open_code"},
    "glob": {"glob", "iglob"},
    # stdlib readers and writers handed a path
    "zipfile": {"ZipFile"},
    "tarfile": {"open", "TarFile"},
    "shelve": {"open"},
    "dbm": {"open"},
    "sqlite3": {"connect"},
    "gzip": {"open", "GzipFile"},
    "bz2": {"open", "BZ2File"},
    "lzma": {"open", "LZMAFile"},
    "codecs": {"open"},
    "fileinput": {"input", "FileInput"},
    "mmap": {"mmap"},
    "shutil": None,
    "tempfile": None,
}
# Metadata probes read no content and change nothing; `probe_lines` reports them apart from `file_io_calls`.
_PROBE_ATTRS = {"exists", "stat", "is_file", "is_dir", "resolve", "iterdir"}


def module_names(tree: ast.Module, module: str) -> set[str]:
    """The local names `module` is bound to: `import m`, `import m as x`, `import m.sub` (binds `m`)."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Import):
            continue
        for alias in node.names:
            if alias.name == module:
                names.add(alias.asname or module)
            elif alias.name.startswith(f"{module}.") and not alias.asname:
                names.add(module)
    return names


def _is_io(module: str, name: str) -> bool:
    funcs = _MODULE_FUNCS[module]
    return funcs is None or name in funcs


def _from_imported(tree: ast.Module) -> dict[str, str]:
    """Local name -> `module.func` for each file-I/O function imported by name from a watched module."""
    return {
        alias.asname or alias.name: f"{node.module}.{alias.name}"
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module in _MODULE_FUNCS and node.level == 0
        for alias in node.names
        if _is_io(node.module, alias.name)
    }


def _attribute_label(func: ast.Attribute, call: ast.Call, aliases: dict[str, set[str]]) -> str | None:
    """The label of a method or module-attribute call that touches the filesystem, else None."""
    base = func.value
    for mod, names in aliases.items():
        if isinstance(base, ast.Name) and base.id in names:
            return f"{mod}.{func.attr}" if _is_io(mod, func.attr) else None
    if func.attr in _IO_ATTRS:
        return f".{func.attr}"
    if func.attr == "replace" and len(call.args) == 1 and not call.keywords:
        return ".replace"
    return None


def _reference_label(node: ast.AST, aliases: dict[str, set[str]], from_names: dict[str, str]) -> str | None:
    """The label of a file-I/O callable referenced as a value (not called here), else None.

    `map(Path.read_text, ps)`, `_o = open`, `f = p.read_bytes`, `map(os.listdir, ps)`, `Z = zipfile.ZipFile`.
    """
    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
        return "open" if node.id == "open" else from_names.get(node.id)
    if not isinstance(node, ast.Attribute):
        return None
    base = node.value
    for mod, names in aliases.items():
        if isinstance(base, ast.Name) and base.id in names:
            return f"{mod}.{node.attr}" if _is_io(mod, node.attr) else None
    on_path_class = isinstance(base, ast.Name) and base.id in _PATH_CLASSES
    if node.attr in _UNAMBIGUOUS_ATTRS or (on_path_class and (node.attr in _IO_ATTRS or node.attr == "replace")):
        return f".{node.attr}"
    return None


def file_io_calls(tree: ast.Module) -> list[tuple[int, str]]:
    """Every (line, label) of a detected file-I/O call, or reference to a file-I/O callable, in a module."""
    aliases = {mod: module_names(tree, mod) for mod in _MODULE_FUNCS}
    from_names = _from_imported(tree)
    called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    out: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        label: str | None = None
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                label = "open" if func.id == "open" else from_names.get(func.id)
            elif isinstance(func, ast.Attribute):
                label = _attribute_label(func, node, aliases)
        elif id(node) not in called and (ref := _reference_label(node, aliases, from_names)):
            label = f"{ref} (reference)"
        if label:
            out.append((getattr(node, "lineno", 0), label))
    return out


def probe_lines(tree: ast.Module) -> list[int]:
    """The lines of a metadata-probe call (`exists`, `stat`, `is_file`, `is_dir`, `resolve`, `iterdir`)."""
    return [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _PROBE_ATTRS
    ]


_WHOLESALE_FUNCS = {
    "dataclasses.asdict",
    "dataclasses.astuple",
    "dataclasses.fields",
    "dataclasses.replace",
    "builtins.vars",
}
_WHOLESALE_MEMBERS = {"model_dump", "model_dump_json", "_asdict", "__dict__"}

# Annotation names the table does not count as a project object.
SKIP = frozenset(
    {
        "Path", "Callable", "Sequence", "Mapping", "Iterable", "Iterator", "Collection", "Any", "Literal",
        "Optional", "Union", "Console", "Pattern", "Match", "Generator", "AbstractSet", "Set", "Counter",
        "Exception", "BaseException", "Logger", "datetime", "TextIO", "BinaryIO", "Event", "Lock", "Thread",
        "MutableMapping", "MutableSequence",
    }
)  # fmt: skip
KINDS = ("used", "passed on", "one field", "unused")
_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)
FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef
Pair = tuple[str, str]
RECURRING = 3  # functions that must take a pair for it to count as recurring
TOP_PAIRS = 10


# ---- the parameter classifier (ast only) ---------------------------------------------------


@dataclass(frozen=True)
class ParamUse:
    """What a function body does with one parameter name: attributes read, call-argument uses, other uses."""

    attrs: frozenset[str]
    passed: int
    other: int

    @property
    def kind(self) -> str:
        """`unused`; `passed on` (only handed to calls); `one field` (one attribute read, nothing else); else `used`."""
        if not (self.attrs or self.passed or self.other):
            return "unused"
        if self.passed and not self.attrs and not self.other:
            return "passed on"
        if len(self.attrs) == 1 and not self.passed and not self.other:
            return "one field"
        return "used"


def param_uses(fn: FunctionNode) -> dict[str, ParamUse]:
    """Every loaded name of a function (nested functions and lambdas included) with how it is used."""
    parents = {child: node for node in ast.walk(fn) for child in ast.iter_child_nodes(node)}
    attrs: defaultdict[str, set[str]] = defaultdict(set)
    passed: Counter[str] = Counter()
    other: Counter[str] = Counter()
    for node in ast.walk(fn):
        if not (isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)):
            continue
        parent = parents.get(node)
        if isinstance(parent, ast.Attribute) and parent.value is node:
            attrs[node.id].add(parent.attr)
        elif isinstance(parent, (ast.Call, ast.keyword)) and not (isinstance(parent, ast.Call) and parent.func is node):
            passed[node.id] += 1
        else:
            other[node.id] += 1
    names = set(attrs) | set(passed) | set(other)
    return {n: ParamUse(frozenset(attrs[n]), passed[n], other[n]) for n in names}


_UNUSED = ParamUse(frozenset(), 0, 0)


def annotation_name(annotation: ast.expr | None) -> str | None:
    """The class name an annotation spells (`X`, `mod.X`, `X | None`), or None for a container or other form."""
    node = annotation
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            node = ast.parse(node.value, mode="eval").body
        except SyntaxError:
            return None
    if isinstance(node, ast.BinOp):
        node = node.left
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def object_params(fn: FunctionNode) -> Iterator[tuple[ast.arg, str]]:
    """Parameters whose annotation names a project object, with that name."""
    for arg in fn.args.args + fn.args.kwonlyargs:
        name = annotation_name(arg.annotation)
        if name and name[:1].isupper() and name not in SKIP and arg.arg not in ("self", "cls"):
            yield arg, name


def node_functions(src: Path) -> Iterator[tuple[str, FunctionNode]]:
    """Every function of the package (nested ones included) with the node (subsystem, platform layer,
    interface, formatters) of its module."""
    for path in sorted(src.rglob("*.py")):
        node_name = ig.node_of(ig.module_name(src, path)) or "(root)"
        for fn in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(fn, _FUNCTION_NODES):
                yield node_name, fn


def shape_counts(src: Path) -> dict[str, Counter[str]]:
    """Per node (subsystem, platform layer, interface, formatters): object-typed parameter counts by kind."""
    rows: dict[str, Counter[str]] = defaultdict(Counter)
    for node_name, fn in node_functions(src):
        uses = param_uses(fn)
        for arg, _ in object_params(fn):
            rows[node_name][uses.get(arg.arg, _UNUSED).kind] += 1
    return rows


def param_pairs(fn: FunctionNode) -> frozenset[Pair]:
    """Every two parameter names (`self` / `cls` left out) a function takes together, names sorted."""
    args = fn.args
    names = {a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]} - {"self", "cls"}
    return frozenset(combinations(sorted(names), 2))


def pair_counts(src: Path) -> tuple[Counter[str], Counter[Pair]]:
    """(per node: functions taking at least one recurring pair, package-wide: functions taking each recurring
    pair). A recurring pair is one that at least `RECURRING` functions take."""
    taken = [(node_name, param_pairs(fn)) for node_name, fn in node_functions(src)]
    per_pair = Counter(pair for _, pairs in taken for pair in pairs)
    recurring = {pair: n for pair, n in per_pair.items() if n >= RECURRING}
    per_node: Counter[str] = Counter(node_name for node_name, pairs in taken if pairs & recurring.keys())
    return per_node, Counter(recurring)


# ---- the typed mypy build and the traversal over it ----------------------------------------


@dataclass(frozen=True)
class TypedBuild:
    """One mypy build with every expression type and the parsed trees kept."""

    graph: dict[str, State]
    types: dict[Expression, Type]


def scripts_dir(pkg_root: Path) -> Path:
    """The maintainer/release scripts folder: `<repo root>/scripts`, the repo root being the parent of `src/`."""
    return pkg_root.parent.parent / "scripts"


def script_files(pkg_root: Path) -> list[Path]:
    """The maintainer scripts the typed build includes beside the package."""
    folder = scripts_dir(pkg_root)
    return sorted(folder.glob("*.py")) if folder.is_dir() else []


def under(path: Path, root: Path) -> bool:
    """True when `path` lies inside `root`."""
    return root.resolve() in path.resolve().parents


def typed_build(pkg_root: Path, config_file: Path) -> TypedBuild:
    """One mypy build of `pkg_root` and the maintainer scripts, with expression types and trees kept.
    The build runs from the repo root, which is where the config's relative paths (`mypy_path`) point."""
    targets = [str(pkg_root), *map(str, script_files(pkg_root))]
    outcome: list[build.BuildResult] = []
    failures: list[BaseException] = []

    def run() -> None:
        try:
            with contextlib.chdir(pkg_root.parent.parent):
                files, options = process_options(["--config-file", str(config_file), *targets], require_targets=True)
                options.export_types = True
                options.incremental = False
                options.preserve_asts = True
                outcome.append(build.build(files, options))
        except BaseException as exc:  # noqa: BLE001 - handed to the caller's thread below
            failures.append(exc)

    # mypy's command line raises the recursion limit and the build recurses deeply; the main thread's native stack
    # (1 MB on Windows) cannot hold that, so the build runs on a thread with a stack sized for it (Windows accepts at most 256 MB).
    limit = sys.getrecursionlimit()
    stack = threading.stack_size(BUILD_STACK_BYTES)
    sys.setrecursionlimit(RECURSION_LIMIT)
    try:
        worker = threading.Thread(target=run)
        worker.start()
        worker.join()
    finally:
        threading.stack_size(stack)
        sys.setrecursionlimit(limit)
    if failures:
        raise failures[0]
    result = outcome[0]
    return TypedBuild({**result.graph}, result.types)


def instances(typ: Type) -> Iterator[Instance]:
    """The class instances a type can be: union members, a NamedTuple's class, a `type[X]` item."""
    proper = get_proper_type(typ)
    if isinstance(proper, UnionType):
        for item in proper.items:
            yield from instances(item)
    elif isinstance(proper, Instance):
        yield proper
    elif isinstance(proper, TupleType):
        yield proper.partial_fallback
    elif isinstance(proper, TypeType):
        yield from instances(proper.item)


def top_contexts(tree: Node) -> Iterator[tuple[str, Node]]:
    """Each top-level def of a module, plus every other module-level statement as `<module>`."""
    for node in tree.defs:  # type: ignore[attr-defined]
        if isinstance(node, (FuncDef, ClassDef, OverloadedFuncDef)):
            yield node.name, node
        elif isinstance(node, Decorator):
            yield node.func.name, node
        else:
            yield MODULE_BODY, node


def methods(node: Node) -> Iterator[FuncDef]:
    """The functions of a top-level context: itself, its decorated function, or a class's methods."""
    if isinstance(node, FuncDef):
        yield node
    elif isinstance(node, Decorator):
        yield node.func
    elif isinstance(node, ClassDef):
        for item in node.defs.body:
            if isinstance(item, FuncDef):
                yield item
            elif isinstance(item, Decorator):
                yield item.func


def definition_name(expr: Expression, types: Mapping[Expression, Type]) -> str | None:
    """Fully qualified name of the function or class a name/member expression denotes."""
    node = getattr(expr, "node", None)
    if isinstance(node, Decorator):
        return node.func.fullname
    if isinstance(node, (FuncDef, OverloadedFuncDef, TypeInfo)):
        return node.fullname
    typ = get_proper_type(types[expr]) if expr in types else None
    if isinstance(typ, CallableType) and typ.definition is not None:
        return typ.definition.fullname
    if isinstance(typ, Overloaded) and typ.items and typ.items[0].definition is not None:
        return typ.items[0].definition.fullname
    return None


@dataclass
class Facts:
    """What reached contexts do with records and callables, as mypy sees it."""

    field_reads: set[tuple[str, str]]
    wholesale: set[str]
    passed: dict[str, set[str]]
    called: set[str]
    escapes: set[str]
    splat: set[str]
    own: set[str]


def _positions(pyast: ast.Module) -> tuple[set[Position], dict[Position, ast.Call]]:
    """Attribute store/delete positions and call-target positions of a parsed module."""
    stores: set[Position] = set()
    calls_at: dict[Position, ast.Call] = {}
    for node in ast.walk(pyast):
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
            stores.add((node.lineno, node.col_offset, node.end_lineno, node.end_col_offset))
        if isinstance(node, ast.Call):
            f = node.func
            calls_at[(f.lineno, f.col_offset, f.end_lineno, f.end_col_offset)] = node
    return stores, calls_at


def collect_facts(typed: TypedBuild, pkg_root: Path, in_scope: Callable[[str, str], bool]) -> Facts:
    """The typed facts of every context `in_scope(module, def)` accepts, and of every maintainer script."""
    own = {name for name, state in typed.graph.items() if under(Path(state.xpath), pkg_root)}
    facts = Facts(set(), set(), defaultdict(set), set(), set(), set(), own)
    scripts = scripts_dir(pkg_root)
    for modname, state in typed.graph.items():
        tree = state.tree
        xpath = Path(state.xpath)
        is_script = tree is not None and under(xpath, scripts)
        if tree is None or not (modname in own or is_script):
            continue
        in_cache = modname in own and xpath.resolve().relative_to(pkg_root.resolve()).as_posix().startswith(CACHE_DIR)
        stores, calls_at = _positions(ast.parse(xpath.read_text(encoding="utf-8")))
        for ctx_name, ctx_node in top_contexts(tree):
            if is_script or in_scope(modname, ctx_name):
                _scan_context(facts, ctx_node, typed.types, stores, calls_at, in_cache)
    return facts


def _by_pos(node: Node) -> dict[Position, Expression]:
    """Every name and member expression under a node, keyed by position."""
    visitor = NameAndMemberCollector()
    node.accept(visitor)
    return {(e.line, e.column, e.end_line, e.end_column): e for e in [*visitor.member_exprs, *visitor.name_exprs]}


def _arg_infos(
    arg: ast.expr, by_pos: Mapping[Position, Expression], types: Mapping[Expression, Type]
) -> Iterator[TypeInfo]:
    """Classes an argument expression evaluates to: a typed name/member, or a call of a class/function."""
    if isinstance(arg, ast.Call):
        callee = by_pos.get((arg.func.lineno, arg.func.col_offset, arg.func.end_lineno, arg.func.end_col_offset))
        node = getattr(callee, "node", None)
        if isinstance(node, TypeInfo):
            yield node
        elif callee is not None and callee in types:
            ret = get_proper_type(types[callee])
            if isinstance(ret, CallableType):
                for inst in instances(ret.ret_type):
                    yield inst.type
        return
    expr = by_pos.get((arg.lineno, arg.col_offset, arg.end_lineno, arg.end_col_offset))
    if expr is not None and expr in types:
        for inst in instances(types[expr]):
            yield inst.type


def _scan_context(
    facts: Facts,
    ctx_node: Node,
    types: dict[Expression, Type],
    stores: set[Position],
    calls_at: dict[Position, ast.Call],
    in_cache: bool,
) -> None:
    by_pos = _by_pos(ctx_node)
    for pos, expr in by_pos.items():
        if isinstance(expr, MemberExpr) and pos not in stores and expr.expr in types:
            _record_member_read(facts, expr, types, in_cache)
        target = definition_name(expr, types)
        if target is None:
            continue
        call = calls_at.get(pos)
        if call is None:
            facts.escapes.add(target)
            continue
        _record_call(facts, target, call)
        if not call.args or in_cache:
            continue
        if target in _WHOLESALE_FUNCS:
            for info in _arg_infos(call.args[0], by_pos, types):
                facts.wholesale.update(b.fullname for b in info.mro if b.module_name in facts.own)
        elif target == "builtins.getattr" and len(call.args) >= 2:
            _record_getattr(facts, call, list(_arg_infos(call.args[0], by_pos, types)))


def _record_member_read(facts: Facts, expr: MemberExpr, types: dict[Expression, Type], in_cache: bool) -> None:
    if isinstance(get_proper_type(types[expr.expr]), AnyType):
        facts.field_reads.add(("<any>", expr.name))
    for inst in instances(types[expr.expr]):
        for base in inst.type.mro:
            facts.field_reads.add((base.fullname, expr.name))
            if expr.name in _WHOLESALE_MEMBERS and not in_cache and base.module_name in facts.own:
                facts.wholesale.add(base.fullname)


def _record_call(facts: Facts, target: str, call: ast.Call) -> None:
    facts.called.add(target)
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        facts.splat.add(target)
    facts.passed[target].add(f"#pos{len(call.args)}")
    facts.passed[target].update(k.arg for k in call.keywords if k.arg)


def _record_getattr(facts: Facts, call: ast.Call, subjects: list[TypeInfo]) -> None:
    name_arg = call.args[1]
    constant = isinstance(name_arg, ast.Constant) and isinstance(name_arg.value, str)
    for info in subjects:
        for base in info.mro:
            if constant:
                facts.field_reads.add((base.fullname, str(getattr(name_arg, "value", ""))))
            elif base.module_name in facts.own:
                facts.wholesale.add(base.fullname)


# ---- the functions of the package ----------------------------------------------------------


@dataclass(frozen=True)
class Function:
    """One top-level function or method: its mypy definition, its `ast` node and the targets it calls."""

    module: str
    rel: str
    qualname: str
    func: FuncDef
    node: FunctionNode
    owner: TypeInfo | None
    calls: frozenset[str]
    direct_io: bool

    def params(self) -> list[tuple[str, Type]]:
        """(name, declared type) of each parameter, `self` / `cls` left out."""
        sig = self.func.type
        if not isinstance(sig, CallableType) or len(sig.arg_types) != len(self.func.arguments):
            return []
        pairs = [(a.variable.name, t) for a, t in zip(self.func.arguments, sig.arg_types, strict=True)]
        return pairs if self.owner is None or self.func.is_static else pairs[1:]


def _ast_functions(tree: ast.Module) -> dict[tuple[str, int], FunctionNode]:
    """Every function of a module keyed by (qualified name, `def` line)."""
    out: dict[tuple[str, int], FunctionNode] = {}

    def visit(body: list[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, _FUNCTION_NODES):
                out[(prefix + node.name, node.lineno)] = node
            elif isinstance(node, ast.ClassDef):
                visit(node.body, f"{prefix}{node.name}.")
            elif isinstance(node, (ast.If, ast.Try)):
                visit(node.body + node.orelse, prefix)

    visit(tree.body, "")
    return out


def package_functions(typed: TypedBuild, pkg_root: Path) -> list[Function]:
    """Every top-level function and method of the package that mypy and `ast` both see."""
    out: list[Function] = []
    for modname, state in typed.graph.items():
        tree = state.tree
        xpath = Path(state.xpath)
        if tree is None or not under(xpath, pkg_root):
            continue
        rel = xpath.resolve().relative_to(pkg_root.resolve()).as_posix()
        pyast = ast.parse(xpath.read_text(encoding="utf-8"))
        index = _ast_functions(pyast)
        calls_at = _positions(pyast)[1]
        io_lines = {line for line, _ in file_io_calls(pyast)} | set(probe_lines(pyast))
        for _, ctx_node in top_contexts(tree):
            for func in methods(ctx_node):
                qual = func.fullname.removeprefix(f"{modname}.")
                node = index.get((qual, func.line))
                if node is None:
                    continue
                by_pos = _by_pos(func)
                calls = frozenset(
                    target
                    for pos, expr in by_pos.items()
                    if pos in calls_at and (target := definition_name(expr, typed.types))
                )
                owner = None if func.info is FUNC_NO_INFO else func.info
                direct = any(node.lineno <= line <= (node.end_lineno or node.lineno) for line in io_lines)
                out.append(Function(modname, rel, qual, func, node, owner, calls, direct))
    return out


# ---- movable core --------------------------------------------------------------------------


def _unplain(typ: Type, own: set[str], run_name: str, aliases: frozenset[str] = frozenset()) -> bool:
    """True when a declared type is the run context, a project port Protocol or a callable, at any depth.
    `aliases` holds the type aliases being expanded, so a recursive alias is read once."""
    if isinstance(typ, TypeAliasType):
        if typ.alias is None or typ.alias.fullname in aliases:
            return False
        aliases = aliases | {typ.alias.fullname}
    proper = get_proper_type(typ)
    if isinstance(proper, CallableType):
        return True
    if isinstance(proper, Instance):
        info = proper.type
        if info.fullname in {run_name, "builtins.function"} or (info.is_protocol and info.module_name in own):
            return True
        return any(_unplain(a, own, run_name, aliases) for a in proper.args)
    if isinstance(proper, (UnionType, TupleType)):
        return any(_unplain(i, own, run_name, aliases) for i in proper.items)
    return isinstance(proper, TypeType) and _unplain(proper.item, own, run_name, aliases)


def io_functions(functions: list[Function], pkg: str) -> set[str]:
    """Fullnames of functions that do I/O: a direct file-I/O call or metadata probe in the body, a definition in
    an adapter or config module, a call of a port method or a run-context method, or a call (through resolved
    targets, constructors included) of any function that does."""
    layers = (f"{pkg}.core.platform.adapters", f"{pkg}.core.platform.config")
    run_name = f"{pkg}.core.platform.config.run_context.RunContext"
    own = {f.module for f in functions}
    by_name = {f.func.fullname: f for f in functions}
    init_of: dict[str, list[str]] = defaultdict(list)
    for fn in functions:
        if fn.owner is not None and fn.func.name in {"__init__", "__post_init__"}:
            init_of[fn.owner.fullname].append(fn.func.fullname)
    callers: dict[str, set[str]] = defaultdict(set)
    seed: set[str] = set()
    for fn in functions:
        name = fn.func.fullname
        if fn.direct_io or fn.module.startswith(tuple(f"{p}." for p in layers)) or fn.module in layers:
            seed.add(name)
        for target in fn.calls:
            callee = by_name.get(target)
            if callee is not None and callee.owner is not None and callee.module in own:
                port_or_run = callee.owner.is_protocol or callee.owner.fullname == run_name
                if port_or_run:
                    seed.add(name)
            for resolved in [target, *init_of.get(target, [])]:
                callers[resolved].add(name)
    io = set(seed)
    stack = list(seed)
    while stack:
        for caller in callers.get(stack.pop(), ()):
            if caller not in io:
                io.add(caller)
                stack.append(caller)
    return io


def movable_functions(typed: TypedBuild, pkg_root: Path) -> tuple[list[Function], set[str]]:
    """(the module-level functions and static methods, the fullnames of those that are movable). Movable = all
    parameters are plain values (no run context, port Protocol or callable) and the function does no I/O."""
    pkg = pkg_root.name
    functions = package_functions(typed, pkg_root)
    own = {f.module for f in functions}
    run_name = f"{pkg}.core.platform.config.run_context.RunContext"
    io = io_functions(functions, pkg)
    eligible = [fn for fn in functions if fn.owner is None or fn.func.is_static]
    movable = {
        fn.func.fullname
        for fn in eligible
        if fn.func.fullname not in io and not any(_unplain(t, own, run_name) for _, t in fn.params())
    }
    return eligible, movable


def movable_counts(typed: TypedBuild, pkg_root: Path) -> tuple[Counter[str], Counter[str]]:
    """Per node: (functions, movable functions), as `movable_functions` defines them."""
    eligible, movable_names = movable_functions(typed, pkg_root)
    total: Counter[str] = Counter()
    movable: Counter[str] = Counter()
    for fn in eligible:
        node_name = ig.node_of(fn.module) or "(root)"
        total[node_name] += 1
        if fn.func.fullname in movable_names:
            movable[node_name] += 1
    return total, movable


# ---- the one-field leaf --------------------------------------------------------------------


@dataclass(frozen=True)
class Leaf:
    """A function that takes a record, reads one field of it and passes it nowhere."""

    rel: str
    qualname: str
    param: str
    type_name: str
    attr: str

    @property
    def site(self) -> str:
        """`<module path>:<function>(<param>: <Type>) reads <attr>`."""
        return f"{self.rel}:{self.qualname}({self.param}: {self.type_name}) reads {self.attr}"


def _leaf_scope(rel: str) -> bool:
    if rel.startswith("core/"):
        return not rel.startswith(("core/platform/config/", "core/platform/adapters/"))
    return rel.startswith("formatters/")


def _record_infos(typ: Type, pkg: str) -> list[TypeInfo] | None:
    """The run context or dto classes a declared type names; None when it names a Protocol (a port)."""
    run_name = f"{pkg}.core.platform.config.run_context.RunContext"
    found: list[TypeInfo] = []
    for inst in instances(typ):
        info = inst.type
        if info.is_protocol:
            return None
        if info.fullname == run_name or info.module_name.startswith(f"{pkg}.core.platform.dto."):
            found.append(info)
    return found


def _project_protocols(typed: TypedBuild, own: set[str]) -> list[TypeInfo]:
    out: list[TypeInfo] = []
    for modname, state in typed.graph.items():
        if state.tree is None or modname not in own:
            continue
        for name, symbol in state.tree.names.items():
            info = symbol.node
            if isinstance(info, TypeInfo) and info.is_protocol and info.fullname == f"{modname}.{name}":
                out.append(info)
    return out


def _fixed_by_declaration(fn: Function, own: set[str], protocols: list[TypeInfo]) -> bool:
    """True for a method whose class overrides a project base's method or implements a project Protocol that
    declares the method: its signature is set by that declaration."""
    owner = fn.owner
    if owner is None:
        return False
    name = fn.func.name
    if any(name in base.names for base in owner.mro[1:] if base.module_name in own):
        return True
    held = {member for base in owner.mro for member in base.names}
    return any(name in p.names and set(p.protocol_members) <= held for p in protocols if p is not owner)


def one_field_leaves(typed: TypedBuild, pkg_root: Path) -> list[Leaf]:
    """Functions under `core/` (outside `config/` and `adapters/`) or `formatters/` that take the run context
    or a dto record, read one field of it and pass it nowhere. A function referenced as a value anywhere in the
    package, and a method whose signature a project base or Protocol declares, are exempt by declaration."""
    pkg = pkg_root.name
    escapes = collect_facts(typed, pkg_root, lambda _module, _name: True).escapes
    functions = package_functions(typed, pkg_root)
    own = {f.module for f in functions}
    protocols = _project_protocols(typed, own)
    out: list[Leaf] = []
    for fn in functions:
        if not _leaf_scope(fn.rel) or fn.func.fullname in escapes:
            continue
        uses = param_uses(fn.node)
        for name, typ in fn.params():
            records = _record_infos(typ, pkg)
            use = uses.get(name, _UNUSED)
            if not records or use.kind != "one field":
                continue
            if _fixed_by_declaration(fn, own, protocols):
                break
            out.append(Leaf(fn.rel, fn.qualname, name, records[0].name, next(iter(use.attrs))))
    return sorted(out, key=lambda leaf: leaf.site)


def leaves_per_node(leaves: list[Leaf], pkg_root: Path) -> Counter[str]:
    """Violation counts per node (subsystem, platform layer, formatters)."""
    counts: Counter[str] = Counter()
    for leaf in leaves:
        module = f"{pkg_root.name}.{leaf.rel.removesuffix('.py').replace('/', '.')}"
        counts[ig.node_of(module) or "(root)"] += 1
    return counts


# ---- the table -----------------------------------------------------------------------------


def format_table(
    shape: Mapping[str, Counter[str]], total: Counter[str], movable: Counter[str], pairs: Counter[str]
) -> list[str]:
    """One row per node, then the totals; columns are parameters by kind, functions, movable functions and
    functions taking a recurring parameter pair."""
    heads = ["node", "params", *KINDS, "functions", "movable", "pairs"]
    nodes = sorted(set(shape) | set(total) | set(pairs))
    rows = [heads]
    for node_name in [*nodes, "TOTAL"]:
        kinds = sum(shape.values(), Counter()) if node_name == "TOTAL" else shape.get(node_name, Counter())
        funcs = sum(total.values()) if node_name == "TOTAL" else total[node_name]
        mov = sum(movable.values()) if node_name == "TOTAL" else movable[node_name]
        pair = sum(pairs.values()) if node_name == "TOTAL" else pairs[node_name]
        rows.append(
            [node_name, str(sum(kinds.values())), *(str(kinds[k]) for k in KINDS), str(funcs), str(mov), str(pair)]
        )
    widths = [max(len(r[i]) for r in rows) for i in range(len(heads))]
    return [
        f"{r[0]:<{widths[0]}}  " + "  ".join(c.rjust(w) for c, w in zip(r[1:], widths[1:], strict=True)) for r in rows
    ]


def format_top_pairs(pairs: Counter[Pair]) -> str:
    """The most recurring parameter pairs, `root+home 67`, most functions first."""
    top = sorted(pairs.items(), key=lambda item: (-item[1], item[0]))[:TOP_PAIRS]
    return "top pairs: " + (", ".join(f"{a}+{b} {n}" for (a, b), n in top) or "none")


def main(argv: list[str]) -> int:
    """Print the per-node call-shape table of the repo at `argv[1]` (default: this repo)."""
    root = Path(argv[1]).resolve() if len(argv) > 1 else ROOT
    src = root / "src" / "reporails_cli"
    shape = shape_counts(src)
    per_node_pairs, top_pairs = pair_counts(src)
    total, movable = movable_counts(typed_build(src, root / "pyproject.toml"), src)
    print("\n".join(format_table(shape, total, movable, per_node_pairs)))
    print(
        "params: object-typed parameters (capitalised annotation name). functions: module-level functions and "
        "static methods. movable: all parameters plain values, no I/O. pairs: functions (any kind, nested "
        f"included) taking a parameter pair that at least {RECURRING} functions take."
    )
    print(format_top_pairs(top_pairs))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
