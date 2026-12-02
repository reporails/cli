"""`remedy_brief(path, location)` — the full rewrite brief for one workflow location.

`remedy_brief.remedy_brief_tool` builds the brief from an already-resolved location dict (as the
stored `validate` payload carries it, already relative-pathed) and a scan root; it runs the
same single-file pipeline `validate(path=<file>)` runs for each of the location's files.
`server._serve_remedy_brief` is the thin state-lookup wrapper: `no_workflow` / `workflow_requires_pro` /
`location_not_found` structured errors, and a served brief resets the path's call count.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from reporails_cli.core.platform.adapters.git_ignore import git_check_ignore
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.mcp import remedy_brief, server, snapshots
from tests.fake_models import no_models
from tests.fake_ruleset_map import fake_map

pytestmark = [pytest.mark.unit, pytest.mark.subsys_server]

CONTRACT = "Keep every instruction as written; stand-in for the server's text."


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every brief here runs offline, whatever server the shell points at."""
    monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")


def _rules_installed() -> bool:
    from reporails_cli.core.platform.config.config import get_rules_path

    return (get_rules_path() / "core").exists()


requires_rules = pytest.mark.skipif(not _rules_installed(), reason="Rules framework not installed")

_has_onnx_model = (
    Path(__file__).resolve().parents[2]
    / "src"
    / "reporails_cli"
    / "bundled"
    / "models"
    / "minilm-l6-v2"
    / "onnx"
    / "model.onnx"
).exists()
requires_model = pytest.mark.skipif(not _has_onnx_model, reason="Bundled ONNX model not available")


def _fake_map(files: tuple[Any, ...] = ()) -> Any:
    """A minimal stand-in for a mapper `RulesetMap` — `_brief_file_entry` only reads `.atoms`
    (via `atoms_for_file`) and `.files` (via `_file_loading` / `_file_agent`)."""
    return fake_map((), files)


def _main_location(files: list[str]) -> dict[str, Any]:
    return {
        "order": 1,
        "element": "CLAUDE.md",
        "kind": "main",
        "loading": "session_start",
        "files": files,
        "importance": "gate_mover",
        "findings": [
            {
                "rule": "CORE:C:0042",
                "file": "CLAUDE.md",
                "line": 3,
                "pi": 0,
                "message": "Vague instruction.",
                "remedy": "Name it.",
            }
        ],
        "relations": [
            {
                "rule": "CORE:C:0044",
                "file": "CLAUDE.md",
                "line": 5,
                "partner_file": "skills/deploy/SKILL.md",
                "partner_line": 2,
                "message": "Repeats its partner.",
                "remedy": "Delete it here.",
            }
        ],
    }


# ---------------------------------------------------------------------------
# `server._serve_remedy_brief` — state lookup, structured errors, breaker safety
# ---------------------------------------------------------------------------


def setup_module() -> None:
    server.validate_states.clear()


def teardown_module() -> None:
    server.validate_states.clear()


# ── findings from review: the real brief path ────────────────────────────


def _atom(file: Path, line: int, text: str, pi: int = 0, fmt: str = "prose") -> Any:
    return SimpleNamespace(
        line=line,
        position_index=pi,
        text=text,
        charge_value=0,
        named_tokens=["foo"],
        embedding_int8=None,
        unformatted_code=[],
        kind="excitation",
        role="",
        file_path=str(file),
        format=fmt,
        heading_context="",
        scope_conditional=False,
        negative_heading=False,
        plain_text=text,
        modality="none",
        slots=None,
        lead_in="",
        list_depth=0,
        imported_from="",
        imported_line=0,
    )


def _op_location(op: str, line: int, expect: dict[str, Any]) -> dict[str, Any]:
    return {
        "order": 1,
        "element": "CLAUDE.md",
        "kind": "main",
        "loading": "session_start",
        "files": ["CLAUDE.md"],
        "importance": "gate_mover",
        "findings": [{"rule": "CORE:C:0058", "file": "CLAUDE.md", "line": line, "pi": 0, "op": op, "expect": expect}],
        "relations": [],
    }


def _brief_with(monkeypatch, tmp_path: Path, text: str, atoms: list[Any], location: dict[str, Any]) -> dict[str, Any]:
    (tmp_path / "CLAUDE.md").write_text(text, encoding="utf-8")
    built_map = fake_map(atoms)
    monkeypatch.setattr(
        remedy_brief, "run_pipeline_for_path", lambda path, full=False, **_k: ({"files": {}}, built_map, None)
    )
    return remedy_brief.build_remedy_brief(
        RunContext(), location, tmp_path, built_map, preservation_contract=CONTRACT, models=no_models()
    )


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_slot_s_line_is_its_line_after_the_plan_s_edits(monkeypatch, tmp_path: Path) -> None:
    from reporails_cli.core.heal.conformance import check_plan

    text = "# T\n\nDup `foo` line.\n\nKeep `foo`.\n\nOther thing.\n"
    file = tmp_path / "CLAUDE.md"
    atoms = [_atom(file, 3, "Dup `foo` line."), _atom(file, 5, "Keep `foo`."), _atom(file, 7, "Other thing.")]
    location = _op_location("dedupe", 3, {"keep": ["CLAUDE.md", 5]})
    location["findings"].append(
        {"rule": "CORE:C:0042", "file": "CLAUDE.md", "line": 7, "pi": 0, "op": "elaborate", "expect": {}}
    )
    reply = _brief_with(monkeypatch, tmp_path, text, atoms, location)
    (edit,) = reply["edits"]
    (slot,) = reply["slots"]
    after_edits = text.replace(edit["before"], edit["after"], 1).splitlines()
    assert after_edits[slot["line"] - 1] == "Other thing."
    rewritten = [*after_edits[:-1], "Other thing, said once."]
    plan = snapshots.get_plan(file)
    assert plan is not None
    key = str(file)
    assert check_plan(plan, {key: text.splitlines()}, {key: rewritten}, {key: []}) == []


@pytest.mark.unit
@pytest.mark.subsys_server
def test_a_brief_after_a_project_validate_takes_a_fresh_baseline(monkeypatch, tmp_path: Path) -> None:
    import asyncio

    text = "# T\n\nDup `foo` line.\n\nKeep `foo`.\n"
    file = tmp_path / "CLAUDE.md"
    atoms = [_atom(file, 3, "Dup `foo` line."), _atom(file, 5, "Keep `foo`.")]
    location = _op_location("dedupe", 3, {"keep": ["CLAUDE.md", 5]})
    built_map = fake_map(atoms)
    _brief_with(monkeypatch, tmp_path, text, atoms, location)
    edited = "# T\n\nKeep `foo`.\n"
    file.write_text(edited, encoding="utf-8")
    snapshots.record_accepted(file, edited)  # the edited file is one a `validate` reply accepted
    monkeypatch.setattr(server, "unserved_or_model_not_ready_error", lambda _run: None)
    monkeypatch.setattr(
        server,
        "run_pipeline_for_path",
        lambda path, full=False, named=frozenset(), **_k: ({"files": {}}, built_map, None),
    )
    server.validate_states.clear()
    asyncio.run(
        server._run_validate(str(tmp_path), True, None, tmp_path, no_models(), run=RunContext(git_check_ignore()))
    )
    remedy_brief.build_remedy_brief(
        RunContext(), location, tmp_path, built_map, preservation_contract=CONTRACT, models=no_models()
    )
    snap = snapshots.get_snapshot(file)
    assert snap is not None and snap.text == edited


@pytest.mark.unit
@pytest.mark.subsys_server
@pytest.mark.parametrize("op", ["keep-cut", "dedupe", "hoist"])
def test_a_line_the_guide_lets_the_agent_delete_does_not_fail_the_check(monkeypatch, tmp_path: Path, op: str) -> None:
    from reporails_cli.core.heal.preservation import check_rewrite, failed_checks
    from reporails_cli.core.platform.adapters.project_environment import LocalProjectEnvironment

    text = "# T\n\nDup `foo` line.\n\nKeep `foo`.\n\nOther `foo` thing.\n"
    file = tmp_path / "CLAUDE.md"
    atoms = [
        _atom(file, 3, "Dup `foo` line."),
        _atom(file, 5, "Keep `foo`."),
        _atom(file, 7, "Other `foo` thing."),
    ]
    expect = {"keep": ["CLAUDE.md", 5]} if op != "hoist" else {"to": "other.md"}
    _brief_with(monkeypatch, tmp_path, text, atoms, _op_location(op, 3, expect))
    snap = snapshots.get_snapshot(file)
    assert snap is not None
    assert 3 in snap.relation_lines
    new = "# T\n\nKeep `foo`.\n\nOther `foo` thing.\n"
    file.write_text(new, encoding="utf-8")
    fresh = fake_map((_atom(file, 3, "Keep `foo`."), _atom(file, 5, "Other `foo` thing.")))
    assert "lost_instructions" not in failed_checks(
        check_rewrite(snap, file, fresh, new, score=None, scan_root=tmp_path, environment_for=LocalProjectEnvironment)
    )
