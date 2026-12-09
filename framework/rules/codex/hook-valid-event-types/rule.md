---
id: CODEX:S:0003
slug: hook-valid-event-types
title: Hook Valid Event Types
category: structure
type: mechanical
enforcement_required: true
enforcement_mechanism: hook
severity: high
backed_by: []
match: {type: [config, nested_config, hooks]}
supersedes: CORE:S:0027
source: https://learn.chatgpt.com/docs/hooks
---

# Hook Valid Event Types

Hook event keys in `.codex/hooks.json` (or an inline `[hooks]` table in `config.toml`) MUST use recognized Codex event type names (14 events: `SessionStart`, `SessionEnd`, `SubagentStart`, `SubagentStop`, `PreToolUse`, `PermissionRequest`, `PostToolUse`, `PreCompact`, `PostCompact`, `UserPromptSubmit`, `Stop`, `Interrupt`, `PreModelRequest`, `PostModelRequest`). Unrecognized event names are silently ignored, so a typo means the hook never fires.

## Antipatterns

- **Camel-case typos.** Writing event names with wrong capitalization. Codex silently ignores unrecognized keys.
- **Cross-agent event names.** Using event names from another agent's convention instead of Codex's 14 events.
- **Deprecated event names.** Using event names from older versions that have been renamed or removed.

## Pass / Fail

### Pass

```json
{
  "hooks": {
    "SessionStart": [{ "type": "command", "command": "echo hook" }]
  }
}
```

### Fail

```json
{
  "hooks": {
    "onToolUse": [{ "type": "command", "command": "echo hook" }]
  }
}
```

```toml
[[hooks.PreToolUes]]
[[hooks.PreToolUes.hooks]]
type = "command"
command = "echo hook"
```

The TOML form above is the same fail in `.codex/config.toml`; its pass counterpart uses `[[hooks.PreToolUse]]`.

## Limitations

One structural check reads the `hooks` table of `.codex/hooks.json` and of `.codex/config.toml`. It reports each event name Codex does not recognise once, as an error, on the line where that event's first hook starts, however many hooks sit under it. Names are matched exactly, so `pretooluse` and `onToolUse` are reported, and a typo next to a valid event is still caught.

It does not see an event with no hooks under it, or a `.codex/hooks.json` or `config.toml` that does not parse.
