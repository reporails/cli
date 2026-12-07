---
id: ANTIGRAVITY:S:0001
slug: hook-valid-event-types
title: Hook Valid Event Types
category: structure
type: mechanical
enforcement_required: true
enforcement_mechanism: hook
severity: high
backed_by: []
match: {type: hooks}
supersedes: CORE:S:0027
source: https://antigravity.google/docs/hooks/
---

# Hook Valid Event Types

Hook event keys in `.agents/hooks.json` (or the global `~/.gemini/config/hooks.json`) MUST use recognized hook event type names (6 events: `SessionStart`, `PreToolUse`, `PostToolUse`, `PreInvocation`, `PostInvocation`, `Stop`). Unrecognized event names are silently ignored, so a typo means the hook never fires.

## Antipatterns

- **Camel-case typos.** Writing event names with wrong capitalization, such as `"posttooluse"` or `"PreTOOLUse"`. The agent silently ignores unrecognized keys.
- **Cross-agent event names.** Using event names from another agent's convention (e.g. Gemini-CLI's `BeforeTool` or Claude's `SubagentStop`) instead of the 6 Antigravity hook events.
- **Deprecated event names.** Using event names from older versions that have been renamed or removed.

## Pass / Fail

### Pass

```json
{
  "my-linter-hook": {
    "PostToolUse": [
      {
        "matcher": "run_command",
        "hooks": [{ "type": "command", "command": "./scripts/lint.sh" }]
      }
    ]
  }
}
```

### Fail

```json
{
  "my-linter-hook": {
    "onToolUse": [
      {
        "matcher": "run_command",
        "hooks": [{ "type": "command", "command": "./scripts/lint.sh" }]
      }
    ]
  }
}
```

## Limitations

One structural check reads the named hook groups of `.agents/hooks.json`. It reports each event name Antigravity does not recognise once, as an error, on the line where that event's first hook starts, however many hooks sit under it. Names are matched exactly, so `posttooluse` and `BeforeTool` are reported, and a typo next to a valid event is still caught.

It does not see an event with no hooks under it, or a hooks file that does not parse. An event written at the top level of the file, outside any named hook, is reported by this rule's own `event-under-named-hook` check, as an error, since Antigravity ignores it. It does not evaluate matcher or handler contents.
