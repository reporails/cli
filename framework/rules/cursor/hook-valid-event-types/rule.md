---
id: CURSOR:S:0002
slug: hook-valid-event-types
title: Hook Valid Event Types
category: structure
type: mechanical
enforcement_required: true
enforcement_mechanism: hook
severity: high
backed_by: []
match: {type: [config, hooks]}
source: https://cursor.com/docs/hooks
supersedes: CORE:S:0027
---

# Hook Valid Event Types

Hook event keys in `.cursor/hooks.json` MUST use recognized Cursor event type names (21 events). Unrecognized event names are silently ignored, so a typo means the hook never fires.

## Antipatterns

- **Camel-case typos.** Writing event names with wrong capitalization. Cursor silently ignores unrecognized keys.
- **Cross-agent event names.** Using event names from another agent (e.g., Claude's `PreToolUse` instead of Cursor's convention).
- **Deprecated event names.** Using event names from older versions that have been renamed or removed.

## Pass / Fail

### Pass

```json
{
  "hooks": {
    "sessionStart": [{ "type": "command", "command": "echo hook" }]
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

## Limitations

One structural check reads the `hooks` block of `.cursor/hooks.json`. It reports each event name Cursor does not recognise once, as an error, on the line where that event's first hook starts, however many hooks sit under it. Names are matched exactly, so `Stop` and `onToolUse` are reported, and a typo next to a valid event is still caught.

It does not see an event with no hooks under it, or a hooks file that does not parse. Hook content outside the `hooks` key is reported by the `hooks` key check this rule inherits.
