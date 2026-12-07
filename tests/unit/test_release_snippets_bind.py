"""Inline Python in release scripts, workflows and the action calls today's signatures.

No type checker reads a `python -c` text or a heredoc, so this test extracts each one that imports
`reporails_cli`, resolves every imported name and binds every call to an imported name against its
real signature.
"""

from __future__ import annotations

import ast
import importlib
import inspect
import re
from pathlib import Path
from types import ModuleType

import pytest
import yaml

pytestmark = [pytest.mark.unit, pytest.mark.subsys_gates, pytest.mark.module("scripts/pre-release-check.sh")]

ROOT = Path(__file__).resolve().parents[2]
SOURCES = sorted([*ROOT.glob("scripts/*.sh"), *ROOT.glob(".github/workflows/*.yml"), ROOT / "action" / "action.yml"])
PACKAGE = "reporails_cli"
HEREDOC = re.compile(r"python3?\s+-\s*(?:>>\s*\S+\s*)?<<\s*'?(\w+)'?\n(.*?)\n[ \t]*\1\b", re.DOTALL)
DOUBLE_QUOTED = re.compile(r'python3?"?\s+-c\s+"((?:\\.|[^"\\])*)"')
SINGLE_QUOTED = re.compile(r"python3?[\"]?\s+-c\s+'([^']*)'")


def _shell_texts(path: Path) -> list[str]:
    """The shell texts of a file: the whole of a `.sh`, each `run:` step of a workflow or action."""
    if path.suffix == ".sh":
        return [path.read_text()]
    found: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "run" and isinstance(value, str):
                    found.append(value)
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(yaml.safe_load(path.read_text()))
    return found


def _python_blocks(shell: str) -> list[str]:
    """Each Python text a shell text hands to `python -c` or a heredoc."""
    blocks = [m.group(2) for m in HEREDOC.finditer(shell)]
    blocks += [re.sub(r'\\(["\\$`])', r"\1", m.group(1)) for m in DOUBLE_QUOTED.finditer(shell)]
    blocks += [m.group(1) for m in SINGLE_QUOTED.finditer(shell)]
    return blocks


def _with_nested(code: str) -> list[ast.Module]:
    """The parsed block, and the parsed text of each string in it that is itself Python importing the package."""
    tree = ast.parse(code)
    nested = [
        ast.parse(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and f"from {PACKAGE}" in node.value
    ]
    return [tree, *nested]


def _snippets() -> list[tuple[str, ast.Module]]:
    out: list[tuple[str, ast.Module]] = []
    for path in SOURCES:
        for shell in _shell_texts(path):
            for block in _python_blocks(shell):
                if f"from {PACKAGE}" in block:
                    out += [(path.relative_to(ROOT).as_posix(), tree) for tree in _with_nested(block)]
    return out


def _imports(tree: ast.Module) -> dict[str, object]:
    """Local name to the object each `from reporails_cli... import name [as alias]` brings in."""
    names: dict[str, object] = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] == PACKAGE):
            continue
        module = importlib.import_module(node.module)
        for alias in node.names:
            if hasattr(module, alias.name):
                names[alias.asname or alias.name] = getattr(module, alias.name)
            else:
                names[alias.asname or alias.name] = importlib.import_module(f"{node.module}.{alias.name}")
    return names


def _target(func: ast.expr, names: dict[str, object]) -> tuple[str, object] | None:
    """The imported object a call names, with its spelling; `None` for any other call."""
    if isinstance(func, ast.Name):
        return (func.id, names[func.id]) if func.id in names else None
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        base = names.get(func.value.id)
        if isinstance(base, ModuleType):
            return f"{func.value.id}.{func.attr}", getattr(base, func.attr)
    return None


def test_the_extractor_finds_the_snippets() -> None:
    files = {file for file, _ in _snippets()}
    assert {
        "scripts/pre-release-check.sh",
        ".github/workflows/ci.yml",
        ".github/workflows/release-wheel.yml",
        ".github/workflows/post-publish-smoke.yml",
        ".github/workflows/test-action-model-cache.yml",
        "action/action.yml",
    } <= files


def test_every_inline_call_binds_to_the_current_signature() -> None:
    failures: list[str] = []
    for file, tree in _snippets():
        names = _imports(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or (hit := _target(node.func, names)) is None:
                continue
            label, fn = hit
            keywords = {k.arg: None for k in node.keywords if k.arg}
            if any(isinstance(a, ast.Starred) for a in node.args) or len(keywords) != len(node.keywords):
                continue
            try:
                inspect.signature(fn).bind(*[None] * len(node.args), **keywords)  # type: ignore[arg-type]
            except TypeError as exc:
                failures.append(f"{file}: {label}(...) line {node.lineno}: {exc}")
    assert not failures, "\n".join(failures)
