"""What each reply's context is made of: an exact total split into estimated categories, the remainder landing in
the system and tools category, built from records shaped as the transcript adapter emits them."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from reporails_cli.core.platform.contract.json_value import as_list
from reporails_cli.core.platform.dto.attachments import AttachmentKind, FileAttachment
from reporails_cli.core.platform.dto.events import (
    EventRecord,
    HarnessEntry,
    PromptEntry,
    ReplyText,
    TokenUsage,
)
from reporails_cli.core.platform.dto.xray_composition import COMPOSITION_KEYS
from reporails_cli.core.platform.dto.xray_sources import ArtifactFile
from tests.unit.xray.test_xray_graph import _agent, _file, _graph, _node, launch, load, rec, reply, result

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]

COLUMNS = ("t", "total", "input", "cache_write", "cache_read", *COMPOSITION_KEYS, "over_estimate", "measured")
Row = dict[str, object]


def _files(root: Path) -> tuple[ArtifactFile, ArtifactFile, ArtifactFile]:
    """An instruction file of 100 tokens, a rule of 200 and a memory note of 100."""
    return (
        _file(root, "CLAUDE.md", 400),
        _file(root, "rules/r.md", 800, "rule"),
        _file(root, "MEMORY.md", 400, "memory"),
    )


def _rows(root: Path, records: Sequence[EventRecord], node: str = "main") -> list[Row]:
    """The reply rows of `node` by column name."""
    graph = _graph(root, records, _files(root))
    rows = _agent(_node(graph, node)).usage.composition.to_json()["replies"]
    return [dict(zip(COLUMNS, as_list(row), strict=True)) for row in as_list(rows)]


def _num(row: Row, key: str) -> int:
    value = row[key]
    assert isinstance(value, int)
    return value


def _attached(seconds: float, *files: ArtifactFile, whole: bool = True) -> list[EventRecord]:
    """The records of Claude Code attaching `files` whole, or only their names, after a compaction."""
    return [
        rec("file_attachment", seconds, item=FileAttachment(item.path, "file" if whole else "compact_file_reference"))
        for item in files
    ]


def _attached_as(seconds: float, kind: AttachmentKind, *files: ArtifactFile) -> list[EventRecord]:
    """The records of Claude Code attaching `files` by `kind`."""
    return [rec("file_attachment", seconds, item=FileAttachment(item.path, kind)) for item in files]


def _note(seconds: float) -> EventRecord:
    """A hook note of 80 characters."""
    return rec("harness", seconds, item=HarnessEntry("hook_note", "h", None, 80, "PreToolUse"))


def _skills(seconds: float, chars: int) -> EventRecord:
    """A skills listing of `chars` characters."""
    return rec("harness", seconds, item=HarnessEntry("skill_list", "skills", 3, chars))


def _typed(seconds: float, chars: int) -> EventRecord:
    """A prompt a person typed."""
    return rec("prompt_submit", seconds, item=PromptEntry(f"p{seconds}", chars, False))


def _said(seconds: float, chars: int) -> EventRecord:
    """Text an agent wrote."""
    return rec("assistant_text", seconds, item=ReplyText(chars, False))


def _returned(seconds: float, chars: int) -> EventRecord:
    """A tool result of `chars` characters."""
    return result(seconds, f"r{seconds}", None, chars)


def _session(root: Path) -> list[EventRecord]:
    """The main agent loads a file, a rule and a memory note, takes a skills listing, three hook notes, a prompt, a
    tool result and its own text; subagent A is launched with a 1600-character brief."""
    claude, rule, memory = _files(root)
    return [
        load(0.1, claude),
        load(0.2, rule),
        load(0.3, memory),
        _skills(0.4, 1600),
        _typed(0.5, 800),
        _note(0.6),
        reply(1, context=10000),
        _note(1.5),
        _returned(2, 2000),
        _said(2.5, 400),
        _note(2.6),
        reply(3, context=12000),
        launch(4, "A", None, "tuA", brief_chars=1600),
        reply(5, "A", context=3000),
        reply(6, context=13000),
    ]


def _hook_row(root: Path, records: Sequence[EventRecord]) -> tuple[str, int, float | None]:
    """The reason, tokens and time of the main agent's hook row at its peak reply."""
    shown = _agent(_node(_graph(root, records, _files(root)), "main")).in_context
    assert shown is not None
    row = next(item for item in shown.rows if item.key == "hooks")
    return row.reason, row.tokens_est, row.t


def _peak(seconds: float) -> EventRecord:
    return rec("assistant_usage", seconds, usage=TokenUsage(f"m{seconds}", 1, 0, 9999, "claude-opus-4-8"))


def _states(tmp_path: Path, records: Sequence[EventRecord]) -> dict[str, str]:
    graph = _graph(tmp_path, records, _files(tmp_path))
    (compaction,) = next(item for item in graph.stations if item.node == "main").compactions
    return {item.source: item.state for item in compaction.files}
