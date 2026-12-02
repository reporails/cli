"""Activation SEAM: a rule file's loading, scope and globs follow the frontmatter keys its
agent's registry config declares (Copilot instructions, Cursor rules, Antigravity rules)."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.mapper.inspect import _detect_file_activation, load_registry
from reporails_cli.core.platform.config.run_context import RunContext

COPILOT = ".github/instructions/a.instructions.md"
CURSOR = ".cursor/rules/a.mdc"
ANTI = ".agents/rules/a.md"


def _loading(root: Path, rel: str, frontmatter: str, registry=None):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"---\n{frontmatter}---\n\nBody.\n" if frontmatter else "Body.\n", encoding="utf-8")
    result = _detect_file_activation(path, root, registry or load_registry(RunContext()), RunContext())[:5]
    return result[:3]
