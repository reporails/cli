"""One glob matcher: `**` spans zero or more directories, anchored or trailing-segment matching."""

from __future__ import annotations




def _reference_match(parts: tuple[str, ...], pattern: tuple[str, ...]) -> bool:
    """The plain recursive reading of a glob: `**` spans zero or more segments, a trailing one at least one."""
    from fnmatch import fnmatchcase

    if not pattern:
        return not parts
    head, rest = pattern[0], pattern[1:]
    if head == "**":
        if not rest:
            return bool(parts)
        return any(_reference_match(parts[skip:], rest) for skip in range(len(parts) + 1))
    return bool(parts) and fnmatchcase(parts[0], head) and _reference_match(parts[1:], rest)


_COMPILED_PATTERNS = [
    "**",
    "**/*.md",
    "a/**/b.md",
    "a/*",
    "*.md",
    "?.md",
    "[ab]/x",
    "[[]a]/*",
    "[*]/x",
    "CLAUDE.md",
    "docs/**",
    "**/a/b/**",
]
_COMPILED_PATHS = [
    "a",
    "a/b.md",
    "a/x/y/b.md",
    "x.md",
    "a/x",
    "b/x",
    "[a]/x",
    "*/x",
    "CLAUDE.md",
    "claude.md",
    "pkg/CLAUDE.md",
    "docs/a/b.md",
    "docs",
    "x/a/b/y",
    "a/b",
]
