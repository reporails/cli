"""The block structure the mapper reads from a markdown file: what the rewrite check counts."""

from __future__ import annotations



_DOC = """---
name: sample
---
# Title

Intro with [a link](./a.md) and a bare https://example.com/x. Code `[no](./code.md)` is no link.

| Key | Value |
|-----|-------|
| `One` | first |
| Two | second |
| | third |

- top
  - nested
- second

```sh
echo "[x](./fenced.md)"
```

- after fence

Setext
------

1. numbered
"""


class _FakeEnvironment:
    def __init__(self, paths: set[str], programs: set[str], manifests: str = "") -> None:
        self._paths, self._programs, self._manifests = paths, programs, manifests

    def path_exists(self, candidate: str) -> bool:
        return candidate in self._paths

    def on_path(self, program: str) -> bool:
        return program in self._programs

    def manifest_text(self) -> str:
        return self._manifests


_PLACES = (
    "---\na: b\n---\nText `a` [l](u.md) ![i](p.png)\n\n    indented\n\n- item\n  more\n\n"
    "> quote\n> next\n\n~~~~\nfenced\n~~~~\n"
)
