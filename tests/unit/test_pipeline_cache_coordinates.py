"""A cached per-file entry is only served to a file whose own coordinates it carries.

Two files that expand to the same content (`CLAUDE.md` holding only `@AGENTS.md`
next to `AGENTS.md`) must each report their own line numbers and import origins,
whichever file was analysed first or whether a cache exists. Byte-identical plain
files still share one entry.
"""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.mapper import pipeline as pl
from reporails_cli.core.mapper.map_cache import MapCache
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.ruleset import Atom, FileRecord

_AGENTS = "# Agents\n\nRun the tests.\n\nUse small commits.\n\nNever push to `main` directly.\n"


def _analyse(paths: list[Path], cache: MapCache, root: Path) -> dict[str, list[tuple[int, str | None, str]]]:
    """Run the classify + cache-write steps for `paths`; return (line, imported_from, text) per file."""
    all_atoms: list[Atom] = []
    needing: list[Atom] = []
    records: list[FileRecord] = []
    for p in paths:
        chash = pl._classify_file(p, cache, all_atoms, needing, root=root, run=RunContext(), segmentation="legacy")
        records.append(FileRecord(path=p.as_posix(), content_hash=chash))
    pl._update_cache_after_embedding(
        cache, all_atoms, needing, records, root=root, expand_user=RunContext().expand_user
    )
    out: dict[str, list[tuple[int, str | None, str]]] = {}
    for a in all_atoms:
        out.setdefault(Path(a.file_path).name, []).append((a.line, a.imported_from, a.text))
    return out


def _project(tmp_path: Path) -> tuple[Path, Path]:
    agents = tmp_path / "AGENTS.md"
    agents.write_text(_AGENTS, encoding="utf-8")
    claude = tmp_path / "CLAUDE.md"
    claude.write_text("@AGENTS.md", encoding="utf-8")
    return claude, agents


def _never_push_line(rows: list[tuple[int, str | None, str]]) -> int:
    return next(line for line, _, text in rows if "Never push" in text)
