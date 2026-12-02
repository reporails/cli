"""`remedy_brief` replies with the plan: exact edits, the few slots, and `validate` checks the result."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import MapStamp
from reporails_cli.formatters.mcp_view import render_text_view
from reporails_cli.interfaces.mcp import remedy_brief, snapshots, tools
from reporails_cli.interfaces.mcp.preservation import with_preservation
from tests.fake_daemon import FakeDaemonTransport
from tests.fake_models import no_models

SPLIT = "*Do not preload a fixed trinity or walk the whole corpus — resolve only the named entries.*"
NEGATION = "*Never bypass `reviewer` on cross-release work.*"
BARE = "Handle errors."
TEXT = f"# Rules\n\n{SPLIT}\n\n{NEGATION}\n\n{BARE}\n\n## Notes\n\nKeep notes short.\n"
C58, C42 = "CORE:C:0058", "CORE:C:0042"

_has_model = (
    Path(__file__).resolve().parents[2] / "src/reporails_cli/bundled/models/minilm-l6-v2/onnx/model.onnx"
).exists()
requires_model = pytest.mark.skipif(not _has_model, reason="Bundled ONNX model not available")


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")


def _finding(rule: str, line: int, op: str, **extra: Any) -> dict[str, Any]:
    return {"rule": rule, "file": "CLAUDE.md", "line": line, "pi": None, "op": op, "expect": {}, **extra}


def _location() -> dict[str, Any]:
    return {
        "order": 1,
        "element": "CLAUDE.md",
        "kind": "main",
        "loading": "session_start",
        "importance": "gate_mover",
        "files": ["CLAUDE.md"],
        "findings": [
            _finding(C58, 3, "split"),
            _finding(C58, 5, "negation-form"),
            _finding(C42, 7, "elaborate", members=[_finding(C42, 7, "together")]),
        ],
        "relations": [],
    }


def _brief(tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    file = tmp_path / "CLAUDE.md"
    file.write_text(TEXT, encoding="utf-8")
    reply = remedy_brief.build_remedy_brief(
        RunContext(), _location(), tmp_path, preservation_contract="stand-in", models=no_models()
    )
    assert "error" not in reply, reply
    return file, reply


def _apply(file: Path, reply: dict[str, Any]) -> None:
    text = file.read_text(encoding="utf-8")
    for edit in reply["edits"]:
        assert text.count(edit["before"]) == 1
        text = text.replace(edit["before"], edit["after"])
    file.write_text(text, encoding="utf-8")


def _conformance(file: Path, root: Path) -> dict[str, Any]:
    payload, ruleset_map, score = tools.run_pipeline_for_path(
        str(file), True, project_root=root, run=RunContext(), models=no_models()
    )
    return with_preservation(payload, file, ruleset_map, score, anchors=RunContext().home().anchors(root))[
        "conformance"
    ]


@pytest.mark.unit
@pytest.mark.subsys_server
def test_the_text_view_lists_conformance() -> None:
    payload = {
        "preservation": {"ok": True},
        "conformance": {
            "ok": False,
            "deviations": [
                {"file": "CLAUDE.md", "line": 9, "op": "outside", "rule": "", "expected": "same", "found": "changed"}
            ],
        },
    }

    lines = render_text_view({}, payload).splitlines()

    assert "conformance.ok: false" in lines
    assert [line for line in lines if line.startswith("conformance.deviation:")] == [
        "conformance.deviation: CLAUDE.md line 9 — outside — expected same, found changed"
    ]


@pytest.mark.unit
@pytest.mark.subsys_server
@pytest.mark.requires_model
@requires_model
def test_a_unicode_line_separator_does_not_shift_the_plan_or_its_check(tmp_path: Path) -> None:
    """A U+2028 inside an item is no line break: the dedupe lands on its own line and the check agrees."""
    from reporails_cli.core.pipeline.mapping import map_instruction_files

    file, other = tmp_path / "CLAUDE.md", tmp_path / "AGENTS.md"
    file.write_text(
        "# Demo\n\n- Run `pytest` before you commit.\u2028Keep it green.\n- Keep `main` deployable.\n"
        "- Use `ruff` for linting.\n- Write small modules.\n",
        encoding="utf-8",
    )
    other.write_text("# Other\n\n- Use `ruff` for linting.\n", encoding="utf-8")
    relation = {
        "rule": "CORE:C:0040",
        "file": "CLAUDE.md",
        "line": 5,
        "op": "dedupe",
        "expect": {"keep": ["AGENTS.md", 3]},
    }
    location = {**_location(), "findings": [], "relations": [relation]}
    project_map = map_instruction_files(
        RunContext(),
        tmp_path,
        [file, other],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )

    reply = remedy_brief.build_remedy_brief(
        RunContext(),
        location,
        tmp_path,
        project_map,
        preservation_contract="stand-in",
        models=no_models(),
    )

    assert [(e["line_start"], e["before"]) for e in reply["edits"]] == [(5, "- Use `ruff` for linting.\n")]
    text = file.read_text(encoding="utf-8").replace("- Use `ruff` for linting.\n", "")
    file.write_text(text, encoding="utf-8")
    fresh = map_instruction_files(
        RunContext(),
        tmp_path,
        [file],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    assert snapshots.check_conformance(file, fresh, text, RunContext().home().anchors(tmp_path)) == {
        "ok": True,
        "deviations": [],
    }
