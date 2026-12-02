"""What an agent's context held at a reply: the latest one by default, and any earlier one counted from the
compaction before it, with the files that compaction dropped left out."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.events import EventRecord
from reporails_cli.core.platform.dto.xray_build import Frame, WorkflowReading
from reporails_cli.core.platform.dto.xray_graph import XrayInContext
from reporails_cli.core.xray.artifacts import build_artifacts
from reporails_cli.core.xray.cost import load_price_list
from reporails_cli.core.xray.derive import epoch
from reporails_cli.core.xray.graph.build import context_at
from reporails_cli.core.xray.graph.sources import build_sources
from reporails_cli.core.xray.vocabulary import vocabulary_for
from tests.unit.xray.test_xray_composition import _attached, _files
from tests.unit.xray.test_xray_graph import at, call, load, rec, reply

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]

DROPPED, KEPT = "r.md", "CLAUDE.md"


def _long(root: Path) -> list[EventRecord]:
    """Two files loaded and a reply of 10000 tokens, a compaction that restores only CLAUDE.md, and two replies."""
    claude, rule, _ = _files(root)
    return [
        load(0.1, claude),
        load(0.2, rule),
        reply(1, context=10000),
        call(1.1, "before", "read"),
        rec("post_compact", 2, source="auto"),
        *_attached(2.5, claude),
        reply(3, context=4000),
        call(3.1, "after", "read"),
        reply(4, context=4500),
    ]


def _at(root: Path, records: Sequence[EventRecord], moment: float, agent: str = "main") -> XrayInContext | None:
    frame = Frame(epoch(at(0)) or 0.0, RunContext().home().anchors(root), {}, {}, {}, False, RunContext().expand_user)
    artifacts = build_artifacts(RunContext(), _files(root), {}, root, advertised={})
    return context_at(
        list(records),
        frame,
        build_sources(RunContext(), artifacts, records, frame),
        vocabulary_for("claude", []),
        load_price_list(),
        workflows=WorkflowReading(()),
        agent=agent,
        at=moment,
    )


def _listed(ic: XrayInContext | None) -> set[str]:
    assert ic is not None
    return {row.label for row in ic.rows if row.key == "source"}


def _rows(ic: XrayInContext | None) -> dict[str, tuple[float | None, str]]:
    assert ic is not None
    return {row.label: (row.t, row.reason) for row in ic.rows if row.key == "source"}


def _reloaded(root: Path) -> list[EventRecord]:
    """Both files loaded at the start, a compaction that drops both, and the dropped one loaded again."""
    claude, rule, _ = _files(root)
    return [
        load(0.1, claude),
        load(0.2, rule),
        reply(1, context=10000),
        rec("post_compact", 2, source="auto"),
        *_attached(2.5, claude),
        load(2.6, rule, memory_type="nested"),
        reply(3, context=4000),
        reply(4, context=4500),
    ]


def test_a_row_reports_the_load_since_the_last_compaction_before_the_reply(tmp_path: Path) -> None:
    records = _reloaded(tmp_path)
    before, after = _rows(_at(tmp_path, records, 1.0)), _rows(_at(tmp_path, records, 3.1))
    assert before[DROPPED][0] == pytest.approx(0.2)
    assert after[DROPPED][0] == pytest.approx(2.6)
    assert after[DROPPED][1] != before[DROPPED][1]
    assert after[KEPT][0] == pytest.approx(2.5)
    assert after[KEPT][1] != before[KEPT][1]


def _restored_before_the_stamp(root: Path) -> list[EventRecord]:
    """A file loaded by a path match, then a compaction whose record is stamped after the whole-file attachment that
    restores it (as the transcript stamps it), the attachment following the compaction in the file."""
    claude, _, _ = _files(root)
    return [
        load(0.1, claude),
        load(1.5, claude, memory_type="nested"),
        reply(1, context=10000),
        rec("post_compact", 2.4, source="auto"),
        *_attached(2.1, claude),
        reply(3, context=4000),
    ]
