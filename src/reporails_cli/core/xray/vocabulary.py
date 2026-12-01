"""What each coding agent calls things: the labels, colours and icons the page draws a session with."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from reporails_cli.core.platform.dto.workflows import WorkflowStatus
from reporails_cli.core.platform.dto.xray import (
    AdapterVocabulary,
    FactKind,
    XrayAgentTypeInfo,
    XrayBurstSettings,
    XrayCategoryInfo,
    XrayCompositionVocabulary,
    XrayContextVocabulary,
    XrayNesting,
    XrayNodeKindInfo,
    XrayRoot,
    XraySourceKindInfo,
    XrayTriggerInfo,
)
from reporails_cli.core.platform.dto.xray_composition import REMAINDER_KEY, XrayCompositionLabel
from reporails_cli.core.platform.dto.xray_sources import XrayBasisLabel, XrayBuiltinInfo, XrayContextText

# Colours handed to the agent types found on disk, in order, cycling.
DISK_TYPE_COLOURS = ("#7FD4A8", "#E8C27A", "#5FC4E8", "#C9A0F0", "#D4B483", "#8FB8A8", "#E89AB8", "#B8C77F")

_GENERIC_ICON = "M5 5h14v14H5z M9 10h6 M9 14h4"
_MAIN_ICON = "M4 6l5 6l-5 6 M12 18h8"
_EXPLORE_ICON = "M11 4a7 7 0 1 0 0 14a7 7 0 1 0 0-14z M20 20l-4-4"
_GENERAL_ICON = "M12 3v6 M12 15v6 M3 12h6 M15 12h6"
_PLAN_ICON = "M9 3h6 M10 3v6l-5 9a2 2 0 0 0 2 3h10a2 2 0 0 0 2-3l-5-9V3"
_FORK_ICON = "M2 12s4-7 10-7s10 7 10 7s-4 7-10 7S2 12 2 12z M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6z"

_CLAUDE_SOURCE_KINDS = (
    XraySourceKindInfo("instructions", "Instructions", "I", False, "loaded", "instruction files", instructions=True),
    XraySourceKindInfo("rule", "Rules", "R", False, "loaded", "rules", instructions=True),
    XraySourceKindInfo("skill", "Skills", "S", False, "loaded", "skills"),
    XraySourceKindInfo("agent", "Agents", "A", True, "launched", "subagents", definitions=True),
    XraySourceKindInfo("memory", "Memory", "M", False, "read", "memory"),
    XraySourceKindInfo("mcp", "MCP servers", "C", False, "connected", "MCP servers"),
    XraySourceKindInfo("hook", "Hooks", "H", False, "fired", "hooks", spine=True),
)

_CLAUDE_AGENT_TYPES = (
    XrayAgentTypeInfo("main", "main", "#6EA8FF", _MAIN_ICON),
    XrayAgentTypeInfo("Explore", "explore", "#4FC7B5", _EXPLORE_ICON),
    XrayAgentTypeInfo("general-purpose", "general", "#A594FF", _GENERAL_ICON),
    XrayAgentTypeInfo("Plan", "plan", "#E8B04E", _PLAN_ICON),
    XrayAgentTypeInfo("fork", "fork", "#EE7FA6", _FORK_ICON),
)

_CLAUDE_CATEGORIES = (
    XrayCategoryInfo("read", "Read", True, "#8A8C92"),
    XrayCategoryInfo("edit", "Edit", True, "#7FD4A8"),
    XrayCategoryInfo("run", "Bash", True, "#E8C27A", True),
    XrayCategoryInfo("mcp", "MCP", False, "#B49CFF"),
    XrayCategoryInfo("agent", "Agents", False, "#9A9CA2"),
    XrayCategoryInfo("other", "Other", False, "#9A9CA2"),
)

_CLAUDE_TRIGGERS = (
    XrayTriggerInfo("session_start", "loaded with the session's instructions"),
    XrayTriggerInfo("path_match", "loaded when a matching file was touched"),
    XrayTriggerInfo("agent", "loaded by the agent"),
    XrayTriggerInfo("inherited", "handed down at launch"),
    XrayTriggerInfo("hook", "added by a hook"),
    XrayTriggerInfo("attached", "attached by Claude Code"),
)

_CLAUDE_FACT_NOTES: dict[FactKind, str] = {
    "memory_unlinked": "{count} not linked",
    "repeated_instructions": "in {contexts} contexts",
    "kind_absent": "No {label} configured",
}

# What a hook's status reads: each phrase the page shows beside a hook, `{count}` and `{reason}` filled from the view,
# `{time}` (seconds into this session), `{when}` and `{session}` (an earlier session's moment and id) left for the page.
HOOK_STATUS_TEXT: dict[str, str] = {
    "fired": "fired {count}\u00d7 \u00b7 last {time}",
    "fired_untimed": "fired {count}\u00d7",
    "never_fired": "never fired \u00b7 {reason}",
    "never": "never fired",
    "checking": "not fired this session \u00b7 checking earlier sessions\u2026",
    "checking_blocked": "not fired this session \u00b7 {reason} \u00b7 checking earlier sessions\u2026",
    "earlier": "not this session \u00b7 last fired {when} (session {session})",
    "earlier_blocked": "not this session \u00b7 last fired {when} (session {session}) \u00b7 {reason}",
    "all_hooks_off": "all hooks are turned off",
    "not_executable": "not executable",
    "folder_missing": "folder missing",
    "script_missing": "script missing",
}

# What a workflow run's status reads on the page, by status.
WORKFLOW_STATUS_TEXT: dict[WorkflowStatus, str] = {
    "running": "running",
    "completed": "completed",
    "failed": "failed",
    "killed": "stopped",
    "unreadable": "not readable",
}

_CLAUDE_COMPOSITION = (
    XrayCompositionLabel("system_tools", "System prompt + tools"),
    XrayCompositionLabel("instructions", "Instruction files"),
    XrayCompositionLabel("rules_skills", "Rules + loaded skills"),
    XrayCompositionLabel("skill_listing", "Skills listing"),
    XrayCompositionLabel("memory", "Memory"),
    XrayCompositionLabel("hook_notes", "Hook notes"),
    XrayCompositionLabel("conversation", "Conversation"),
    XrayCompositionLabel("tool_results", "Tool results"),
)


# The coding agent's own context in display order: what each item holds, and whether its text can be read in the
# transcript.
_CLAUDE_BUILTIN = (
    XrayBuiltinInfo(
        "built_in_rest",
        "System prompt, tools and other built-in context",
        "hidden",
        "Everything Claude Code sent itself that no recorded listing accounts for: the system prompt, the tool "
        "definitions and the rest; no request was recorded to split it",
    ),
    XrayBuiltinInfo(
        "system_prompt", "System prompt", "hidden", "The instructions Claude Code sends before the conversation"
    ),
    XrayBuiltinInfo(
        "tool_definitions",
        "Tool definitions",
        "hidden",
        "{count} tools sent with every request",
        "{count} tool sent with every request",
        unread="tool input schemas",
    ),
    XrayBuiltinInfo(
        "agent_listing", "Agent listing", "shown", "{count} agent descriptions", "{count} agent description"
    ),
    XrayBuiltinInfo(
        "skill_listing", "Skills listing", "shown", "{count} skill descriptions", "{count} skill description"
    ),
    XrayBuiltinInfo(
        "deferred_tools", "Deferred tools", "partial", "{count} tools loaded on demand", "{count} tool loaded on demand"
    ),
    XrayBuiltinInfo("session_context", "Session context", "shown", "Working folder, git state and date"),
    XrayBuiltinInfo(
        "thinking", "Thinking", "partial", "The agent's earlier thinking sent back", unread="signed thinking"
    ),
    XrayBuiltinInfo(
        "harness_other",
        "Other Claude Code messages",
        "partial",
        "Claude Code messages not listed above: {kinds}",
        note_none="Claude Code messages not listed above",
    ),
)

_CLAUDE_BASIS = (
    XrayBasisLabel("measured", "measured"),
    XrayBasisLabel("measured_earlier", "measured · earlier request"),
    XrayBasisLabel("estimate", "estimate"),
)

_CLAUDE_CONTEXT_TEXTS = (
    XrayContextText("task", "Task prompt", "written by the parent"),
    XrayContextText("hooks", "Hooks", "fired {count} times", "fired once"),
    XrayContextText("definition", "Agent definition", "the file the subagent was launched from"),
    XrayContextText("source", "Sources", "files and servers Claude Code put into the context itself"),
    XrayContextText("builtin", "Claude Code's own context", "sent by Claude Code itself, not from your files"),
    XrayContextText(
        "rest",
        "Conversation and tool results",
        "the remainder of the exact total: conversation, tool results and anything not itemised",
    ),
    XrayContextText("tool_io", "Tool calls and results", "a measured share of the request Claude Code recorded"),
    XrayContextText(
        "conversation",
        "Conversation",
        "what the exact total leaves after every other row: what you and the agent wrote",
    ),
    XrayContextText("estimated", "Estimated", "Estimated: no complete recorded request for this reply."),
)

_CLAUDE_BURST = XrayBurstSettings(window_s=90.0, window_share=0.013, min_size=3)


def _claude(disk_types: Sequence[str]) -> AdapterVocabulary:
    """Claude Code's vocabulary, with each agent type found on disk after the built-in ones."""
    known = {item.key for item in _CLAUDE_AGENT_TYPES}
    extra = [name for name in dict.fromkeys(disk_types) if name not in known]
    found = tuple(
        XrayAgentTypeInfo(name, name, DISK_TYPE_COLOURS[number % len(DISK_TYPE_COLOURS)], _GENERIC_ICON)
        for number, name in enumerate(extra)
    )
    return AdapterVocabulary(
        tool="Claude Code",
        root=XrayRoot("main", "main agent"),
        source_kinds=_CLAUDE_SOURCE_KINDS,
        agent_types=(*_CLAUDE_AGENT_TYPES, *found),
        node_kinds=(XrayNodeKindInfo("agent", "Agent", True, True),),
        categories=_CLAUDE_CATEGORIES,
        nesting=XrayNesting(True, None),
        triggers=_CLAUDE_TRIGGERS,
        fact_notes=_CLAUDE_FACT_NOTES,
        composition=XrayCompositionVocabulary(_CLAUDE_COMPOSITION, REMAINDER_KEY),
        burst=_CLAUDE_BURST,
        context=XrayContextVocabulary(_CLAUDE_BUILTIN, _CLAUDE_CONTEXT_TEXTS, _CLAUDE_BASIS),
    )


# The vocabulary of each coding agent, by the agent's name.
VOCABULARIES: dict[str, Callable[[Sequence[str]], AdapterVocabulary]] = {"claude": _claude}


def vocabulary_for(agent: str, disk_types: Sequence[str]) -> AdapterVocabulary:
    """The vocabulary of coding agent `agent`, with the agent types found on disk (`disk_types`) after its
    built-in ones; raises `ValueError` for an agent with no vocabulary."""
    build = VOCABULARIES.get(agent)
    if build is None:
        raise ValueError(f"no x-ray vocabulary for agent {agent!r}")
    return build(disk_types)
