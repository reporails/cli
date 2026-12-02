"""Transcript reading: usage per assistant response, turn ends, subagent runs and instruction loads."""

from __future__ import annotations

import json
import os
import re
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from reporails_cli.core.eventbus.adapters.claude_transcript import ClaudeTranscriptAdapter
from reporails_cli.core.eventbus.context_text import context_text
from reporails_cli.core.eventbus.port import TRANSCRIPT_ADAPTERS, PayloadRefused
from reporails_cli.core.eventbus.transcript import (
    CALL_INPUT_CHARS,
    CALL_RESULT_CHARS,
    call_detail,
    compact_summary,
    last_write,
    opens_with_clear,
    prompt_text,
    read_transcript,
    scan_compact_summaries,
    subagent_brief,
    subagent_output,
    workflow_runs,
)
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.json_value import JsonObject, JsonValue, as_object
from reporails_cli.core.platform.dto.events import EventRecord, TranscriptCursor
from reporails_cli.core.platform.dto.workflows import WorkflowRefused, WorkflowRun

pytestmark = [pytest.mark.unit, pytest.mark.subsys_eventbus]

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "eventbus" / "transcript"
VERSIONS = ["2.1.292", "2.1.301", "2.1.308"]
# The id of a response written as several rows, per version, and the counts the first one carries.
MULTI_ROW = {
    "2.1.292": ("msg_011Cg7bKBZpkQVnFBYzNB43E", (2, 23991, 13911)),
    "2.1.301": ("msg_011Cg8ACXPpjbPBiohByzaaQ", (2, 569, 25438)),
    "2.1.308": ("msg_011CgZ2f4i8X3Gk9apbYH945", None),
}
SUB_2_1_308 = "a27081343121455fb"


def _copy(version: str, tmp_path: Path) -> Path:
    shutil.copytree(FIXTURES / version, tmp_path / version)
    return tmp_path / version / "session.jsonl"


def _of(records: list[EventRecord], event: str) -> list[EventRecord]:
    return [record for record in records if record.event == event]


def test_unknown_row_type_yields_nothing(tmp_path: Path) -> None:
    session = tmp_path / "s.jsonl"
    row = {"type": "queue-operation", "timestamp": "t", "sessionId": "s"}
    session.write_text(json.dumps(row) + "\n", encoding="utf-8")
    records, _ = read_transcript(RunContext().now(), "claude", session, TranscriptCursor())
    assert records == []


HARNESS = "2.1.308-harness"
BRIEF_SUB = "abrief0000000001"


def _text_size(*numbers: int) -> int:
    """The characters of the placeholder texts the harness fixture numbers."""
    return sum(len(f"PLACEHOLDER-TEXT-{number}") for number in numbers)


def test_a_subagent_brief_is_the_text_of_its_first_user_row(tmp_path: Path) -> None:
    session = _copy(HARNESS, tmp_path)
    assert subagent_brief("claude", session, BRIEF_SUB) == "PLACEHOLDER-TEXT-19"
    assert subagent_brief("claude", session, "nosuchagent") is None


def test_a_subagent_brief_joins_text_blocks_and_refuses_a_first_row_that_is_not_a_user_row(tmp_path: Path) -> None:
    session = _copy(HARNESS, tmp_path)
    file = session.parent / "session" / "subagents" / f"agent-{BRIEF_SUB}.jsonl"
    rows = [json.loads(line) for line in file.read_text().splitlines()]
    rows[0]["message"]["content"] = [
        {"type": "text", "text": "ONE"},
        {"type": "image", "source": {}},
        {"type": "text", "text": "TWO"},
    ]
    file.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    assert subagent_brief("claude", session, BRIEF_SUB) == "ONE\n\nTWO"
    rows[0]["type"] = "assistant"
    file.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    with pytest.raises(PayloadRefused):
        subagent_brief("claude", session, BRIEF_SUB)


TURNS = "2.1.309-turns"
COMPACTION = "2.1.309-compaction"


def test_hook_success_with_text_and_a_stop_block_are_notes_with_their_event_and_size(tmp_path: Path) -> None:
    records, _ = read_transcript(RunContext().now(), "claude", _copy(TURNS, tmp_path), TranscriptCursor())
    entries = [r.harness for r in _of(records, "harness") if r.harness]
    assert [(e.kind, e.label, e.event) for e in entries] == [
        ("hook_note", "SessionStart:startup", "SessionStart"),
        ("hook_note", "SessionStart", "SessionStart"),
        ("hook_note", "UserPromptSubmit", "UserPromptSubmit"),
        ("stop_block", "Stop", "Stop"),
        ("hook_note", "PostToolUse:Edit", "PostToolUse"),
    ]
    assert entries[3].chars == len("PLACEHOLDER-TEXT-12")


@pytest.mark.parametrize(
    ("event", "is_note"),
    [
        ("PreToolUse", False),
        ("PostToolUse", False),
        ("Stop", False),
        ("UserPromptSubmit", True),
        ("UserPromptExpansion", True),
        ("SessionStart", True),
        ("PostModelSwitch", True),
    ],
)
def test_a_hook_success_is_context_only_for_the_events_whose_stdout_claude_code_adds(
    tmp_path: Path, event: str, is_note: bool
) -> None:
    session = _copy(TURNS, tmp_path)
    _edit_row(
        session,
        lambda r: as_object(r.get("attachment")).get("hookName") == "PreToolUse:Read",
        lambda r: as_object(r["attachment"]).update(hookEvent=event, hookName="probe"),
    )
    records, _ = read_transcript(RunContext().now(), "claude", session, TranscriptCursor())
    probes = [r.harness for r in _of(records, "harness") if r.harness and r.harness.label == "probe"]
    assert [(p.kind, p.event) for p in probes] == ([("hook_note", event)] if is_note else [])


def test_a_prompt_text_is_read_again_by_its_row_id_and_joins_text_blocks(tmp_path: Path) -> None:
    session = _copy(TURNS, tmp_path)
    assert prompt_text("claude", session, "p-one") == "PLACEHOLDER-TEXT-3"
    assert prompt_text("claude", session, "p-two") == "PLACEHOLDER-TEXT-13PLACEHOLDER-TEXT-14"
    assert prompt_text("claude", session, "q-one") == "PLACEHOLDER-TEXT-15"
    assert prompt_text("claude", session, "nosuchrow") is None
    with pytest.raises(PayloadRefused):
        prompt_text("claude", session, "t-result")


def _edit_row(session: Path, match: Callable[[JsonObject], bool], edit: Callable[[JsonObject], None]) -> None:
    rows = [json.loads(line) for line in session.read_text().splitlines()]
    edit(next(row for row in rows if match(row)))
    session.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_a_delta_row_counts_its_added_items_less_its_removed_ones(tmp_path: Path) -> None:
    records, _ = read_transcript(RunContext().now(), "claude", _copy(COMPACTION, tmp_path), TranscriptCursor())
    deferred = [r.harness.count for r in _of(records, "harness") if r.harness and r.harness.kind == "deferred_tools"]
    assert deferred == [38, 12, 50, 4, -4]


def test_a_compact_boundary_row_is_a_post_compact_record_with_its_trigger(tmp_path: Path) -> None:
    records, _ = read_transcript(RunContext().now(), "claude", _copy(COMPACTION, tmp_path), TranscriptCursor())
    assert [r.source for r in _of(records, "post_compact")] == ["manual"]


def _boundary_kept(tmp_path: Path, preserved: JsonValue | None) -> tuple[list[EventRecord], list[str]]:
    """The compaction records of the compaction fixture whose boundary row carries `preserved` as its
    `preservedMessages` (the key is left out for None), and the refusal reasons."""
    session = _copy(COMPACTION, tmp_path)

    def edit(row: JsonObject) -> None:
        metadata = as_object(row["compactMetadata"])
        if preserved is not None:
            metadata["preservedMessages"] = preserved

    _edit_row(session, lambda r: r.get("subtype") == "compact_boundary", edit)
    records, _ = read_transcript(RunContext().now(), "claude", session, TranscriptCursor())
    return _of(records, "post_compact"), [r.refusal or "" for r in _of(records, "refusal")]


def test_a_boundary_without_preserved_messages_keeps_nothing_and_is_not_refused(tmp_path: Path) -> None:
    compactions, refusals = _boundary_kept(tmp_path, None)
    assert [r.boundary.kept for r in compactions if r.boundary] == [()] and refusals == []


def test_a_boundary_names_the_messages_it_kept(tmp_path: Path) -> None:
    compactions, refusals = _boundary_kept(tmp_path, {"uuids": ["a", "b"]})
    assert [r.boundary.kept for r in compactions if r.boundary] == [("a", "b")] and refusals == []


@pytest.mark.parametrize("preserved", ["a", ["a"], {"uuids": "a"}, {"uuids": ["a", 3]}, {}])
def test_a_boundary_whose_preserved_messages_are_malformed_is_refused(tmp_path: Path, preserved: JsonValue) -> None:
    compactions, refusals = _boundary_kept(tmp_path, preserved)
    assert compactions == [] and len(refusals) == 1 and "preservedMessages" in refusals[0]


def _summary_line(link: str, text: str) -> str:
    row = {"type": "user", "isCompactSummary": True, "parentUuid": link, "message": {"role": "user", "content": text}}
    return json.dumps(row) + "\n"


def test_a_summary_is_read_only_while_its_line_still_links_to_the_boundary_it_was_found_for(tmp_path: Path) -> None:
    session = tmp_path / "session.jsonl"
    session.write_text(_summary_line("b1", "summary one") + _summary_line("b2", "summary two"), encoding="utf-8")
    spans, _ = scan_compact_summaries("claude", session, None, 0)
    assert [compact_summary("claude", session, None, span) for span in spans] == ["summary one", "summary two"]
    session.write_text(_summary_line("b2", "summary two") + _summary_line("b9", "summary tre"), encoding="utf-8")
    assert compact_summary("claude", session, None, spans[0]) is None


def _tool_result(result: object) -> JsonObject:
    return {
        "type": "user",
        "uuid": "u1",
        "sessionId": "s",
        "timestamp": "2026-10-31T10:00:00.000Z",
        "message": {
            "role": "user",
            "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "Launching skill"}],
        },
        "toolUseResult": result,
    }


def _deferred_row(**fields: JsonValue) -> JsonObject:
    return {
        "type": "attachment",
        "sessionId": "s",
        "timestamp": "2026-10-31T10:00:00.000Z",
        "attachment": {"type": "deferred_tools_delta", **fields},
    }


def test_tools_re_added_by_name_count_with_size_zero_and_are_not_refused() -> None:
    names = [f"tool_{n}" for n in range(9)]
    (record,) = ClaudeTranscriptAdapter().resolve_row(
        _deferred_row(addedNames=names, addedLines=[], readdedNames=names), None
    )
    entry = record.harness
    assert entry is not None and entry.count == 9 and entry.chars == 0
    assert entry.added == () and entry.readded == tuple(names)


def test_failed_mcp_servers_are_read_from_object_entries_with_or_without_an_error_code() -> None:
    failed = [
        {"name": "reddit", "errorCode": "CONNECTION_CLOSED", "error": "Connection closed"},
        {"name": "plugin:reporails:reporails", "error": "Skipping connection (recent failure)"},
    ]
    (record,) = ClaudeTranscriptAdapter().resolve_row(
        _deferred_row(addedNames=["a"], addedLines=["x"], failedMcpServers=failed, pendingMcpServers=["p"]), None
    )
    entry = record.harness
    assert entry is not None and entry.failed == ("reddit", "plugin:reporails:reporails")
    assert entry.pending == ("p",)


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ("reddit", "has no string name"),
        ({"error": "boom"}, "has no string name"),
        ({"name": 3}, "has no string name"),
        ({"name": "reddit", "errorCode": 5}, "errorCode is not a string"),
        ({"name": "reddit", "error": []}, "error is not a string"),
    ],
)
def test_a_failed_mcp_server_entry_that_is_not_a_named_object_is_refused_naming_the_field(
    entry: JsonValue, message: str
) -> None:
    with pytest.raises(PayloadRefused, match=f"failedMcpServers entry {message}"):
        ClaudeTranscriptAdapter().resolve_row(
            _deferred_row(addedNames=["a"], addedLines=["x"], failedMcpServers=[entry]), None
        )


def test_a_listing_delta_with_names_and_no_items_is_refused() -> None:
    row = {
        "type": "attachment",
        "sessionId": "s",
        "timestamp": "2026-10-31T10:00:00.000Z",
        "attachment": {"type": "agent_listing_delta", "addedTypes": ["writer"], "addedLines": []},
    }
    with pytest.raises(PayloadRefused, match="readdedNames"):
        ClaudeTranscriptAdapter().resolve_row(row, None)


def _assistant_row(**message: object) -> JsonObject:
    usage = {"input_tokens": 1, "cache_creation_input_tokens": 2, "cache_read_input_tokens": 3}
    return {
        "type": "assistant",
        "sessionId": "s",
        "timestamp": "2026-10-31T10:00:00.000Z",
        "message": {"id": "msg_1", "usage": usage, **message},
    }


def test_a_reply_carries_the_model_its_row_names_and_the_model_survives_the_stored_record() -> None:
    (record,) = ClaudeTranscriptAdapter().resolve_row(_assistant_row(model="claude-opus-5"), None)
    assert record.usage is not None and record.usage.model == "claude-opus-5"
    assert EventRecord.from_json(record.to_json()).usage == record.usage
    (bare,) = ClaudeTranscriptAdapter().resolve_row(_assistant_row(), None)
    assert bare.usage is not None and bare.usage.model is None
    assert EventRecord.from_json(bare.to_json()).usage == bare.usage


def test_a_reply_whose_model_is_not_a_string_is_refused() -> None:
    with pytest.raises(PayloadRefused, match="model"):
        ClaudeTranscriptAdapter().resolve_row(_assistant_row(model=5), None)


def _listing_row(**fields: object) -> JsonObject:
    attachment = {"type": "skill_listing", "content": "abc", "skillCount": 2, **fields}
    return {"type": "attachment", "sessionId": "s", "timestamp": "2026-10-31T10:00:00.000Z", "attachment": attachment}


def test_a_skill_listing_row_names_its_skills_only_when_the_row_carries_them() -> None:
    (named,) = ClaudeTranscriptAdapter().resolve_row(_listing_row(names=["a", "b"]), None)
    (bare,) = ClaudeTranscriptAdapter().resolve_row(_listing_row(), None)
    assert named.harness is not None and named.harness.names == ("a", "b")
    assert bare.harness is not None and bare.harness.names is None
    with pytest.raises(PayloadRefused, match="names"):
        ClaudeTranscriptAdapter().resolve_row(_listing_row(names="a"), None)


HANDOFFS = "2.1.309-handoffs"
SUB_A, SUB_B, SUB_C, SUB_D, SUB_E = (
    "aaaa0000000000001",
    "abbb0000000000002",
    "accc0000000000003",
    "addd0000000000004",
    "aeee0000000000005",
)


def _handoff_records(tmp_path: Path) -> list[EventRecord]:
    records, _ = read_transcript(RunContext().now(), "claude", _copy(HANDOFFS, tmp_path), TranscriptCursor())
    return records


def _copy_session(tmp_path: Path) -> Path:
    return _copy(HANDOFFS, tmp_path) if not (tmp_path / HANDOFFS).exists() else tmp_path / HANDOFFS / "session.jsonl"


def test_the_command_of_a_main_and_a_subagent_call_is_read_back_by_call_id(tmp_path: Path) -> None:
    session = _copy_session(tmp_path)
    main = call_detail("claude", session, None, "toolu_bash2", "Bash", shell=True)
    assert main is not None and main.text == "PLACEHOLDER-COMMAND --flag" and main.tool == "Bash"
    sub = call_detail("claude", session, SUB_D, "toolu_bashD", "Bash", shell=True)
    assert sub is not None and sub.text == "PLACEHOLDER-SUB-COMMAND"
    assert call_detail("claude", session, None, "toolu_bashD", "Bash", shell=True) is None
    assert call_detail("claude", session, SUB_D, "toolu_nosuch", "Bash", shell=True) is None
    with pytest.raises(PayloadRefused, match="unknown agent"):
        call_detail("nosuch", session, None, "toolu_bash2", "Bash", shell=True)


def test_a_read_call_reads_back_its_input_and_result_with_no_command(tmp_path: Path) -> None:
    detail = call_detail("claude", _copy_session(tmp_path), None, "toolu_read1", "Read", shell=False)
    assert detail is not None and detail.text is None and detail.truncated is False
    assert json.loads(detail.input) == {"file_path": "/work/proj/CLAUDE.md"} and "\n  " in detail.input
    assert detail.result == "PLACEHOLDER-FILE-TEXT" * 10


def test_a_call_with_no_result_reads_back_none_and_a_big_one_is_cut_at_the_bound(tmp_path: Path) -> None:
    session = _copy_session(tmp_path)
    big = "x" * (CALL_RESULT_CHARS + 50)
    rows = [
        _assistant_row(
            content=[{"type": "tool_use", "id": "t_big", "name": "Read", "input": {"p": "y" * CALL_INPUT_CHARS}}]
        ),
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t_big", "content": big}]}},
        _assistant_row(content=[{"type": "tool_use", "id": "t_open", "name": "Read", "input": {}}]),
    ]
    session.write_text("".join(json.dumps(row) + "\n" for row in rows))
    cut = call_detail("claude", session, None, "t_big", "Read", shell=False)
    assert cut is not None and cut.truncated and len(cut.input) == CALL_INPUT_CHARS
    assert cut.result == big[:CALL_RESULT_CHARS]
    open_call = call_detail("claude", session, None, "t_open", "Read", shell=False)
    assert open_call is not None and open_call.result is None and open_call.truncated is False


def test_a_shell_call_with_no_command_has_no_text_to_read_back(tmp_path: Path) -> None:
    session = _copy_session(tmp_path)
    with pytest.raises(PayloadRefused, match="no string command"):
        call_detail("claude", session, None, "toolu_edit1", "Edit", shell=True)


def _call_row(name: str, tool_input: object, use_id: str = "toolu_1") -> JsonObject:
    row = _assistant_row(content=[{"type": "tool_use", "id": use_id, "name": name, "input": tool_input}])
    return row


def _result_row(block: JsonObject) -> JsonObject:
    return {
        "type": "user",
        "sessionId": "s",
        "timestamp": "2026-10-31T10:00:00.000Z",
        "message": {"role": "user", "content": [{"type": "tool_result", **block}]},
    }


@pytest.mark.parametrize(
    ("name", "category", "server"),
    [
        ("Grep", "read", None),
        ("MultiEdit", "edit", None),
        ("PowerShell", "run", None),
        ("Task", "agent", None),
        ("mcp__claude_ai_Notion__notion-search", "mcp", "claude_ai_Notion"),
        ("mcp__reporails-dev__validate", "mcp", "reporails-dev"),
        ("EnterWorktree", "other", None),
    ],
)
def test_a_tool_name_falls_in_its_category_and_an_mcp_name_names_its_server(
    name: str, category: str, server: str | None
) -> None:
    tool_input: JsonObject = {"command": "x"} if category == "run" else {}
    (_, record) = ClaudeTranscriptAdapter().resolve_row(_call_row(name, tool_input), None)
    assert record.tool is not None and (record.tool.category, record.tool.server) == (category, server)


def test_resolve_call_refuses_a_row_without_the_call() -> None:
    adapter = ClaudeTranscriptAdapter()
    assert adapter.resolve_call(_call_row("Bash", {"command": "ls -la"}), "toolu_1") == "ls -la"
    with pytest.raises(PayloadRefused, match="no tool call toolu_2"):
        adapter.resolve_call(_call_row("Bash", {"command": "ls"}), "toolu_2")


def _meta(**fields: object) -> JsonObject:
    return {"agentType": "general-purpose", **fields}  # type: ignore[dict-item]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("description", 3),
        ("parentAgentId", 3),
        ("toolUseId", 3),
        ("requestShape", 3),
        ("spawnDepth", "2"),
        ("spawnDepth", True),
        ("stoppedByUser", "yes"),
    ],
)
def test_a_meta_field_of_the_wrong_type_is_refused_naming_it(field: str, value: object) -> None:
    first = {"type": "user", "sessionId": "s", "timestamp": "2026-10-31T10:00:00.000Z", "message": {"content": "hi"}}
    with pytest.raises(PayloadRefused, match=field):
        ClaudeTranscriptAdapter().resolve_subagent("a1", _meta(**{field: value}), first)


def test_a_meta_file_without_the_optional_fields_reads_as_a_foreground_launch_of_nothing_known() -> None:
    first = {"type": "user", "sessionId": "s", "timestamp": "2026-10-31T10:00:00.000Z", "message": {"content": "hello"}}
    record = ClaudeTranscriptAdapter().resolve_subagent("a1", _meta(), first)
    launch = record.launch
    assert launch is not None and launch.brief_chars == 5
    assert (launch.description, launch.parent_id, launch.tool_use_id, launch.depth) == (None, None, None, None)
    assert (launch.stopped, launch.background) == (False, False)


def _text_row(*blocks: JsonObject) -> JsonObject:
    return _assistant_row(content=list(blocks))


def test_an_assistant_row_with_text_yields_the_size_of_its_text_and_never_the_text() -> None:
    row = _text_row(
        {"type": "text", "text": "hello"}, {"type": "thinking", "thinking": "zzz"}, {"type": "text", "text": "!!"}
    )
    records = ClaudeTranscriptAdapter().resolve_row(row, "sub")
    assert [r.event for r in records] == ["assistant_usage", "assistant_text"]
    assert records[1].subagent_id == "sub" and records[1].reply is not None and records[1].reply.chars == 7
    assert "hello" not in json.dumps(records[1].to_json())


def _reply_row(text: str, **message: object) -> JsonObject:
    return _assistant_row(content=[{"type": "text", "text": text}], **message)


def _first_row(content: object) -> JsonObject:
    return {"type": "user", "sessionId": "s", "timestamp": "2026-10-31T10:00:00.000Z", "message": {"content": content}}


@pytest.mark.parametrize("content", [[], "", [{"type": "image", "source": {}}]])
def test_a_subagent_whose_first_row_holds_no_text_keeps_its_run_record_with_an_unknown_brief(content: object) -> None:
    adapter = ClaudeTranscriptAdapter()
    meta: JsonObject = {"agentType": "Explore", "description": "look", "toolUseId": "tu1"}
    run = adapter.resolve_subagent("a1", meta, _first_row(content))
    assert run.subagent_type == "Explore"
    assert run.launch is not None and run.launch.brief_chars is None and run.launch.tool_use_id == "tu1"
    with pytest.raises(PayloadRefused):
        adapter.resolve_brief(_first_row(content))


def test_the_adapter_says_which_assistant_row_holds_a_call() -> None:
    adapter = ClaudeTranscriptAdapter()
    block = {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": "ls"}}
    row = _assistant_row(content=[{"type": "text", "text": "x"}, block])
    assert adapter.holds_call(row, "toolu_1") and not adapter.holds_call(row, "toolu_2")
    assert not adapter.holds_call({**row, "type": "user"}, "toolu_1")
    assert not adapter.holds_call(_assistant_row(content="plain"), "toolu_1")


def test_a_reply_carries_output_and_the_cache_write_split_through_the_stored_record() -> None:
    usage = {
        "input_tokens": 1,
        "cache_creation_input_tokens": 30,
        "cache_read_input_tokens": 3,
        "output_tokens": 7,
        "cache_creation": {"ephemeral_5m_input_tokens": 10, "ephemeral_1h_input_tokens": 20},
    }
    row = _assistant_row()
    as_object(row["message"])["usage"] = usage
    (record,) = ClaudeTranscriptAdapter().resolve_row(row, None)
    assert record.usage is not None
    assert (record.usage.output_tokens, record.usage.cache_write_5m_tokens, record.usage.cache_write_1h_tokens) == (
        7,
        10,
        20,
    )
    assert EventRecord.from_json(record.to_json()).usage == record.usage


def test_a_reply_without_the_new_counts_reads_them_as_none_and_an_old_stored_record_still_loads() -> None:
    (record,) = ClaudeTranscriptAdapter().resolve_row(_assistant_row(), None)
    assert record.usage is not None
    assert (record.usage.output_tokens, record.usage.cache_write_5m_tokens, record.usage.cache_write_1h_tokens) == (
        None,
        None,
        None,
    )
    stored = record.to_json()
    old_usage = {
        key: value
        for key, value in as_object(stored["usage"]).items()
        if not key.endswith(("_5m_tokens", "_1h_tokens", "output_tokens"))
    }
    loaded = EventRecord.from_json({**stored, "usage": old_usage}).usage
    assert loaded is not None and loaded.output_tokens is None and loaded.input_tokens == 1


@pytest.mark.parametrize(
    "bad",
    [
        {"output_tokens": "many"},
        {"output_tokens": 1.5},
        {"cache_creation": {"ephemeral_5m_input_tokens": "x"}},
        {"cache_creation": [1]},
    ],
)
def test_a_present_count_that_is_not_a_whole_number_refuses_the_row(bad: JsonObject) -> None:
    row = _assistant_row()
    usage = as_object(as_object(row["message"])["usage"])
    as_object(row["message"])["usage"] = {**usage, **bad}
    with pytest.raises(PayloadRefused):
        ClaudeTranscriptAdapter().resolve_row(row, None)


def test_a_call_is_read_back_in_one_pass_over_the_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    session = _copy_session(tmp_path)
    opened: list[Path] = []
    original = Path.open

    def counting(self: Path, *args: object, **kwargs: object) -> object:
        opened.append(self)
        return original(self, *args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(Path, "open", counting)
    detail = call_detail("claude", session, None, "toolu_read1", "Read", shell=False)
    assert detail is not None and detail.result == "PLACEHOLDER-FILE-TEXT" * 10
    assert opened.count(session) == 1


def _shaped_subagent(tmp_path: Path, rows: list[dict[str, object]]) -> Path:
    session = tmp_path / "s1.jsonl"
    session.write_text("", encoding="utf-8")
    folder = tmp_path / "s1" / "subagents"
    folder.mkdir(parents=True)
    (folder / "agent-aaa.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return session


def _shape(shape_hash: str, system: list[str]) -> dict[str, object]:
    blocks = [{"type": "text", "text": text} for text in system]
    return {"type": "api-request-shape", "shapeHash": shape_hash, "shape": {"system": blocks, "tools": [{"name": "A"}]}}


def test_an_agents_system_prompt_is_the_text_of_the_shape_its_request_names(tmp_path: Path) -> None:
    request = {"type": "api-request", "id": "r1", "shapeHash": "two", "keep": 0, "tail": []}
    session = _shaped_subagent(tmp_path, [_shape("one", ["WRONG"]), _shape("two", ["SYS-A", "SYS-B"]), request])
    assert context_text("claude", session, "aaa", "r1", "system_prompt") == ["SYS-A\n\nSYS-B"]
    assert context_text("claude", session, "nosuchagent", "r1", "system_prompt") is None
    assert context_text("claude", session, "aaa", "r2", "system_prompt") is None


def test_an_agents_tool_definitions_are_each_tool_with_its_description(tmp_path: Path) -> None:
    request = {"type": "api-request", "id": "r1", "shapeHash": "one", "keep": 0, "tail": []}
    shape = _shape("one", ["SYS"])
    shape["shape"]["tools"] = [{"name": "Read", "description": "Reads a file"}, {"name": "Bare"}]
    session = _shaped_subagent(tmp_path, [shape, request])
    assert context_text("claude", session, "aaa", "r1", "tool_definitions") == ["Read\nReads a file\n\nBare"]


def test_a_request_naming_a_shape_the_file_lacks_has_no_system_prompt(tmp_path: Path) -> None:
    request = {"type": "api-request", "id": "r1", "shapeHash": "gone", "keep": 0, "tail": []}
    session = _shaped_subagent(tmp_path, [_shape("one", ["SYS"]), request])
    assert context_text("claude", session, "aaa", "r1", "system_prompt") is None


def test_a_shape_whose_system_is_not_a_list_is_refused(tmp_path: Path) -> None:
    request = {"type": "api-request", "id": "r1", "shapeHash": "one", "keep": 0, "tail": []}
    bad = {"type": "api-request-shape", "shapeHash": "one", "shape": {"system": "x", "tools": []}}
    session = _shaped_subagent(tmp_path, [bad, request])
    with pytest.raises(PayloadRefused, match=r"shape\.system"):
        context_text("claude", session, "aaa", "r1", "system_prompt")


def _walked(tmp_path: Path, notes: str, *, kept: bool) -> Path:
    """A subagent file whose second request keeps the first request's messages (or drops them); the first names a
    reminder blob, and an agent listing attachment was recorded before it."""
    reminder = {"role": "user", "content": notes}
    listing = {
        "type": "attachment",
        "sessionId": "s1",
        "timestamp": "2026-11-01T10:00:00.000Z",
        "attachment": {"type": "agent_listing_delta", "addedTypes": ["h"], "addedLines": ["- h: x"]},
    }
    blob = {"type": "api-request-blob", "hash": "n", "message": reminder}
    stamp = {"sessionId": "s1", "timestamp": "2026-11-01T10:00:01.000Z"}
    first = {"type": "api-request", "id": "r1", "shapeHash": "one", "keep": 0, "tail": ["n"], **stamp}
    second = {"type": "api-request", "id": "r2", "shapeHash": "one", "keep": 1 if kept else 0, "tail": [], **stamp}
    return _shaped_subagent(tmp_path, [_shape("one", ["SYS"]), listing, blob, first, second])


def test_the_other_messages_are_the_notes_of_the_requests_own_message_chain(tmp_path: Path) -> None:
    session = _walked(tmp_path, "<system-reminder>hello</system-reminder>", kept=True)
    assert context_text("claude", session, "aaa", "r2", "harness_other") == ["<system-reminder>hello</system-reminder>"]


def test_a_request_that_drops_a_message_does_not_show_its_text(tmp_path: Path) -> None:
    session = _walked(tmp_path, "<system-reminder>hello</system-reminder>", kept=False)
    assert context_text("claude", session, "aaa", "r2", "harness_other") == []


def test_a_listed_item_is_the_text_its_attachment_recorded_and_no_other_message_repeats_it(tmp_path: Path) -> None:
    session = _walked(tmp_path, "<system-reminder>- h: x</system-reminder>", kept=True)
    assert context_text("claude", session, "aaa", "r1", "agent_listing") == ["- h: x"]
    assert context_text("claude", session, "aaa", "r1", "harness_other") == []


def test_a_hook_that_exits_non_zero_without_blocking_is_a_failed_firing_with_its_exit_code_and_stderr(
    tmp_path: Path,
) -> None:
    session = _copy(TURNS, tmp_path)
    row: JsonObject = {
        "type": "attachment",
        "uuid": "h-failed",
        "timestamp": "2026-10-31T10:00:09.000Z",
        "sessionId": "11111111-2222-3333-4444-555555555555",
        "version": "2.1.311",
        "cwd": "/work/proj",
        "attachment": {
            "type": "hook_non_blocking_error",
            "hookName": "Stop",
            "hookEvent": "Stop",
            "toolUseID": "tool-1",
            "command": "$CLAUDE_PROJECT_DIR/.claude/hooks/check.sh",
            "exitCode": 1,
            "stderr": "PLACEHOLDER-STDERR",
            "stdout": "",
            "durationMs": 8127,
        },
    }
    with session.open("a", encoding="utf-8") as out:
        out.write(json.dumps(row) + "\n")
    records, _ = read_transcript(RunContext().now(), "claude", session, TranscriptCursor())
    (failed,) = [r.hook for r in _of(records, "hook_firing") if r.hook and r.hook.id == "h-failed"]
    assert (failed.label, failed.event, failed.decision) == ("Stop", "Stop", "failed")
    assert (failed.exit_code, failed.duration_ms, failed.chars) == (1, 8127, len("PLACEHOLDER-STDERR"))
    assert failed.command == "$CLAUDE_PROJECT_DIR/.claude/hooks/check.sh"
    assert not _of(records, "refusal")
    assert ClaudeTranscriptAdapter().resolve_hook_output(row) == "PLACEHOLDER-STDERR"


def _user_row(content: JsonValue, **extra: JsonValue) -> str:
    return json.dumps({"type": "user", "message": {"content": content}, **extra}) + "\n"


def test_a_transcript_opens_with_clear_when_its_first_non_note_user_row_is_the_command(tmp_path: Path) -> None:
    clear = "<command-name>/clear</command-name>"
    opened = tmp_path / "a.jsonl"
    opened.write_text("not json\n" + _user_row("note", isMeta=True) + _user_row(clear) + _user_row("hi"))
    typed = tmp_path / "b.jsonl"
    typed.write_text(_user_row("hi") + _user_row(clear))
    quoted = tmp_path / "c.jsonl"
    quoted.write_text(_user_row(f"why does {clear} reset the id?"))
    assert opens_with_clear("claude", opened) is True
    assert opens_with_clear("claude", typed) is False
    assert opens_with_clear("claude", quoted) is False
    assert opens_with_clear("claude", tmp_path / "missing.jsonl") is False
    assert opens_with_clear("nobody", opened) is False


def test_opens_with_clear_asks_the_adapter_registered_for_the_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[JsonObject] = []

    class OtherAgent:
        """Only the part of a transcript adapter this read asks for."""

        agent = "other"

        def opens_with_clear(self, row: JsonObject) -> bool | None:
            asked.append(row)
            return True

    monkeypatch.setitem(TRANSCRIPT_ADAPTERS, "other", OtherAgent())
    session = tmp_path / "s.jsonl"
    session.write_text(_user_row("hi"))
    assert opens_with_clear("other", session) is True
    assert asked == [{"type": "user", "message": {"content": "hi"}}]


def _attachment_session(tmp_path: Path, *attachments: JsonObject, boundary: JsonObject | None = None) -> Path:
    stamp = {"sessionId": "s1", "timestamp": "2026-11-03T10:00:00Z", "cwd": "/p"}
    rows: list[JsonObject] = [{"type": "system", "subtype": "compact_boundary", **(boundary or {}), **stamp}]
    rows += [{"type": "attachment", "attachment": item, **stamp} for item in attachments]
    path = tmp_path / "session.jsonl"
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    return path


def test_a_file_attachment_names_its_path_and_never_holds_the_file_text(tmp_path: Path) -> None:
    whole = {"type": "file", "filename": "/p/a.md", "content": {"type": "text", "file": {"content": "SECRET-TEXT"}}}
    named = {"type": "compact_file_reference", "filename": "/p/b.md", "displayPath": "b.md"}
    records, _ = read_transcript(
        RunContext().now(), "claude", _attachment_session(tmp_path, whole, named), TranscriptCursor()
    )
    attached = [
        (r.attachment.path, r.attachment.kind == "file") for r in _of(records, "file_attachment") if r.attachment
    ]
    assert attached == [("/p/a.md", True), ("/p/b.md", False)]
    assert "SECRET-TEXT" not in repr(records) + json.dumps([r.to_json() for r in records])


def test_a_file_attachment_without_a_filename_is_a_refusal(tmp_path: Path) -> None:
    records, _ = read_transcript(
        RunContext().now(),
        "claude",
        _attachment_session(tmp_path, {"type": "file", "content": {}}),
        TranscriptCursor(),
    )
    assert not _of(records, "file_attachment")
    assert any("filename" in (r.refusal or "") for r in _of(records, "refusal"))


def test_a_compaction_names_the_rows_it_kept(tmp_path: Path) -> None:
    kept = {"compactMetadata": {"trigger": "manual", "preservedMessages": {"uuids": ["u1", "u2"]}}}
    records, _ = read_transcript(
        RunContext().now(), "claude", _attachment_session(tmp_path, boundary=kept), TranscriptCursor()
    )
    (compaction,) = _of(records, "post_compact")
    assert compaction.boundary is not None and compaction.boundary.kept == ("u1", "u2")


def _recall_row(memories: JsonValue) -> JsonObject:
    row = _deferred_row()
    row["attachment"] = {"type": "relevant_memories", **({} if memories is None else {"memories": memories})}
    return row


def test_a_subagent_output_is_read_from_the_source_it_is_asked_for_and_never_stored(tmp_path: Path) -> None:
    session = _copy_session(tmp_path)
    handed = subagent_output("claude", session, SUB_A, "handback", None)
    assert handed is not None and handed.startswith("PLACEHOLDER-HANDBACK") and len(handed) == 480
    assert subagent_output("claude", session, SUB_C, "reply", None) == "PLACEHOLDER-TEXT-30"
    returned = subagent_output("claude", session, SUB_D, "result", "toolu_agentD")
    assert returned is not None and returned.startswith("PLACEHOLDER-D-REPORT")


def test_a_subagent_output_is_none_when_its_source_holds_no_text(tmp_path: Path) -> None:
    session = _copy_session(tmp_path)
    assert subagent_output("claude", session, SUB_C, "handback", None) is None
    assert subagent_output("claude", session, SUB_B, "reply", None) is None
    assert subagent_output("claude", session, "nosuchagent", "reply", None) is None
    assert subagent_output("claude", session, SUB_D, "result", "toolu_nosuchcall") is None


def test_a_subagent_output_from_a_result_needs_the_launching_call_and_a_known_agent(tmp_path: Path) -> None:
    session = _copy_session(tmp_path)
    with pytest.raises(PayloadRefused, match="launching call"):
        subagent_output("claude", session, SUB_D, "result", None)
    with pytest.raises(PayloadRefused, match="unknown agent"):
        subagent_output("nosuchagent", session, SUB_A, "handback", None)


def test_a_reply_lookup_skips_an_assistant_row_the_adapter_refuses(tmp_path: Path) -> None:
    session = tmp_path / "session.jsonl"
    refused = _assistant_row(content=[{"type": "text"}])
    final = _assistant_row(content=[{"type": "text", "text": "the final reply"}])
    folder = tmp_path / "session" / "subagents"
    folder.mkdir(parents=True)
    (folder / "agent-aaaa.jsonl").write_text("".join(json.dumps(row) + "\n" for row in (refused, final)))
    assert subagent_output("claude", session, "aaaa", "reply", None) == "the final reply"


def test_a_name_only_attachment_is_a_harness_record_of_size_zero(tmp_path: Path) -> None:
    attachment: JsonObject = {"type": "environment", "content": "SECRET-TEXT"}
    records, _ = read_transcript(
        RunContext().now(), "claude", _attachment_session(tmp_path, attachment), TranscriptCursor()
    )
    entries = [r.harness for r in _of(records, "harness") if r.harness]
    assert [(e.kind, e.label, e.count, e.chars) for e in entries] == [("unsized", "environment", None, 0)]
    assert "SECRET-TEXT" not in repr(records)


def test_an_unknown_attachment_type_is_still_dropped(tmp_path: Path) -> None:
    records, _ = read_transcript(
        RunContext().now(), "claude", _attachment_session(tmp_path, {"type": "zzz_unknown"}), TranscriptCursor()
    )
    assert _of(records, "harness") == []


WORKFLOW = "2.1.311-workflow"
WF_RUN = "wf_test01"
WF_A, WF_B = "awf0000000000001", "awf0000000000002"
WF_AGENTS = [(WF_A, 0, "Build", "PLACEHOLDER-LABEL-1"), (WF_B, 1, "Verify", "PLACEHOLDER-LABEL-2")]


def _workflow_session(tmp_path: Path) -> Path:
    shutil.copytree(FIXTURES / WORKFLOW, tmp_path / WORKFLOW)
    return tmp_path / WORKFLOW / "session.jsonl"


def test_last_write_moves_when_only_a_workflow_file_is_touched(tmp_path: Path) -> None:
    session = _workflow_session(tmp_path)
    root = session.with_suffix("")
    targets = [
        root / "subagents" / "workflows" / WF_RUN / f"agent-{WF_A}.jsonl",
        root / "subagents" / "workflows" / WF_RUN / "journal.jsonl",
        root / "workflows" / f"{WF_RUN}.json",
    ]
    for index, target in enumerate(targets):
        stamp = 4_000_000_000 + index
        os.utime(target, (stamp, stamp))
        assert last_write(session) == stamp
        assert last_write(session, main_only=True) != stamp


def test_brief_output_and_call_detail_resolve_a_workflow_agent_id(tmp_path: Path) -> None:
    session = _workflow_session(tmp_path)
    assert subagent_brief("claude", session, WF_A) == "PLACEHOLDER-WF-BRIEF-1"
    assert subagent_output("claude", session, WF_B, "reply", None) == "PLACEHOLDER-WF-REPLY-2"
    detail = call_detail("claude", session, WF_A, "toolu_wfbash", "Bash", shell=True)
    assert detail is not None and detail.text == "PLACEHOLDER-WF-COMMAND"
    assert detail.result == "PLACEHOLDER-WF-RESULT"
    assert call_detail("claude", session, None, "toolu_wfbash", "Bash", shell=True) is None
    assert subagent_brief("claude", session, "anosuch") is None


def test_workflow_runs_return_the_run_record_with_its_agents(tmp_path: Path) -> None:
    (run,) = workflow_runs("claude", _workflow_session(tmp_path))
    assert (run.run_id, run.name, run.status) == (WF_RUN, "PLACEHOLDER-WORKFLOW", "completed")
    assert run.phases == ("Build", "Verify")
    assert (run.duration_ms, run.total_tokens, run.start_time) == (130000, 4200, 1795113523095)
    assert [(a.agent_id, a.phase_index, a.phase_title, a.label) for a in run.agents] == WF_AGENTS


WF_HANDBACK_1 = json.dumps({"status": "built", "note": "PLACEHOLDER-WF-HANDBACK-1"}, indent=2, ensure_ascii=False)
WF_HANDBACK_2 = "PLACEHOLDER-WF-HANDBACK-2"


def test_only_an_agent_the_journal_holds_an_accepted_result_for_carries_its_size(tmp_path: Path) -> None:
    session = _workflow_session(tmp_path)
    (run,) = workflow_runs("claude", session)
    assert [(a.agent_id, a.result_chars) for a in run.agents] == [
        (WF_A, len(WF_HANDBACK_1)),
        (WF_B, len(WF_HANDBACK_2)),
    ]
    journal = session.with_suffix("") / "subagents" / "workflows" / WF_RUN / "journal.jsonl"
    rows = journal.read_text().splitlines()
    journal.write_text("\n".join(row for row in rows if not (WF_B in row and '"result"' in row)) + "\n")
    (run,) = workflow_runs("claude", session)
    assert [(a.agent_id, a.result_chars) for a in run.agents] == [(WF_A, len(WF_HANDBACK_1)), (WF_B, None)]


def test_a_journal_result_row_with_no_agent_id_refuses_the_run(tmp_path: Path) -> None:
    session = _workflow_session(tmp_path)
    journal = session.with_suffix("") / "subagents" / "workflows" / WF_RUN / "journal.jsonl"
    with journal.open("a") as handle:
        handle.write(json.dumps({"type": "result", "agentId": 7, "result": {}}) + "\n")
    (refused,) = workflow_runs("claude", session)
    assert isinstance(refused, WorkflowRefused) and "agentId" in refused.reason


def test_a_workflow_agent_s_hand_back_text_is_the_result_the_run_accepted(tmp_path: Path) -> None:
    session = _workflow_session(tmp_path)
    assert subagent_output("claude", session, WF_A, "handback", None) == WF_HANDBACK_1
    assert subagent_output("claude", session, WF_B, "handback", None) == WF_HANDBACK_2


def test_a_run_with_no_record_file_yet_is_running_with_phases_from_its_agents(tmp_path: Path) -> None:
    session = _workflow_session(tmp_path)
    (session.with_suffix("") / "workflows" / f"{WF_RUN}.json").unlink()
    (run,) = workflow_runs("claude", session)
    assert (run.run_id, run.status, run.name) == (WF_RUN, "running", None)
    assert run.phases == ("Build", "Verify")
    assert (run.duration_ms, run.total_tokens, run.start_time) == (None, None, None)
    assert [(a.agent_id, a.phase_index, a.phase_title, a.label) for a in run.agents] == WF_AGENTS


@pytest.mark.parametrize(
    ("key", "value", "reason"),
    [
        ("status", 3, "status"),
        ("status", "paused", "none of running"),
        ("runId", "wf_other", "run other than"),
        ("phases", {}, "not a list"),
        ("durationMs", "long", "durationMs"),
        ("workflowProgress", [{"agentId": WF_A}], "phaseIndex"),
    ],
)
def test_a_malformed_run_record_is_refused_for_that_run_only(
    key: str, value: object, reason: str, tmp_path: Path
) -> None:
    session = _workflow_session(tmp_path)
    record = session.with_suffix("") / "workflows" / f"{WF_RUN}.json"
    original = json.loads(record.read_text())
    record.write_text(json.dumps({**original, key: value}))
    good = original | {"runId": "wf_good", "workflowProgress": [], "phases": []}
    (record.parent / "wf_good.json").write_text(json.dumps(good))
    found = {run.run_id: run for run in workflow_runs("claude", session)}
    refused, readable = found[WF_RUN], found["wf_good"]
    assert isinstance(refused, WorkflowRefused) and re.search(reason, refused.reason)
    assert isinstance(readable, WorkflowRun)


def test_a_record_file_that_is_not_json_is_refused_for_that_run_only(tmp_path: Path) -> None:
    session = _workflow_session(tmp_path)
    record = session.with_suffix("") / "workflows" / f"{WF_RUN}.json"
    good = json.loads(record.read_text()) | {"runId": "wf_good", "workflowProgress": [], "phases": []}
    (record.parent / "wf_good.json").write_text(json.dumps(good))
    record.write_text('{"runId": "wf_test01", "status": "comp')
    found = {run.run_id: run for run in workflow_runs("claude", session)}
    refused = found[WF_RUN]
    assert isinstance(refused, WorkflowRefused) and "not readable JSON" in refused.reason
    assert isinstance(found["wf_good"], WorkflowRun)


def test_a_session_with_no_workflow_has_no_runs(tmp_path: Path) -> None:
    assert workflow_runs("claude", _copy_session(tmp_path)) == ()
    with pytest.raises(PayloadRefused, match="unknown agent"):
        workflow_runs("nosuch", _copy_session(tmp_path))
