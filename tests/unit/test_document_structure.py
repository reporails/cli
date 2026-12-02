"""The block structure the mapper reads from a markdown file: what the rewrite check counts."""

from __future__ import annotations

import pytest

from reporails_cli.core.mapper.classify import leading_prohibition
from reporails_cli.core.mapper.structure import paragraph_lines
from reporails_cli.core.platform.adapters.project_environment import LocalProjectEnvironment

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


@pytest.mark.unit
@pytest.mark.subsys_map
def test_a_leading_prohibition_is_read_from_the_words_not_the_markup() -> None:
    assert leading_prohibition("**Never** push") is not None
    assert leading_prohibition("Do not push") is not None
    assert leading_prohibition("Always push") is None


class _FakeEnvironment:
    def __init__(self, paths: set[str], programs: set[str], manifests: str = "") -> None:
        self._paths, self._programs, self._manifests = paths, programs, manifests

    def path_exists(self, candidate: str) -> bool:
        return candidate in self._paths

    def on_path(self, program: str) -> bool:
        return program in self._programs

    def manifest_text(self) -> str:
        return self._manifests


@pytest.mark.unit
@pytest.mark.subsys_map
def test_invented_named_asks_the_environment_instead_of_reading_the_disk() -> None:
    from types import SimpleNamespace

    from reporails_cli.core.heal.preservation.named import invented_named

    atoms = [SimpleNamespace(line=3, format="prose", named_tokens=["src/app.py", "mytool run", "ghost", "make all"])]
    env = _FakeEnvironment({"src/app.py"}, {"mytool"}, "all:\n\tmake all\n")
    assert invented_named("Original text.", atoms, env) == [{"line": 3, "token": "ghost"}]
    assert [e["token"] for e in invented_named("Original text.", atoms, None)] == [
        "src/app.py",
        "mytool run",
        "ghost",
        "make all",
    ]


@pytest.mark.unit
@pytest.mark.subsys_map
def test_local_environment_reads_paths_programs_and_manifests(tmp_path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("x", encoding="utf-8")
    (tmp_path / "Makefile").write_text("build:\n\tgo build\n", encoding="utf-8")
    env = LocalProjectEnvironment(tmp_path, tmp_path / "src")
    assert env.path_exists("src/a.py") and env.path_exists("a.py")
    assert not env.path_exists("src/missing.py")
    assert env.on_path("python3") or env.on_path("sh")
    assert not env.on_path("no-such-program-xyz")
    assert "go build" in env.manifest_text()
    assert LocalProjectEnvironment(None).manifest_text() == ""


_PLACES = (
    "---\na: b\n---\nText `a` [l](u.md) ![i](p.png)\n\n    indented\n\n- item\n  more\n\n"
    "> quote\n> next\n\n~~~~\nfenced\n~~~~\n"
)


@pytest.mark.unit
@pytest.mark.subsys_map
def test_paragraph_lines_are_plain_prose_outside_list_items() -> None:
    assert paragraph_lines(_PLACES) == [(3, 3), (10, 11)]
