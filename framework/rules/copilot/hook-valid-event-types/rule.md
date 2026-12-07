---
id: COPILOT:S:0003
slug: hook-valid-event-types
title: Hook Valid Event Types
category: structure
type: mechanical
enforcement_required: true
enforcement_mechanism: hook
severity: high
backed_by: []
match: {type: [config, hooks]}
supersedes: CORE:S:0027
source: https://docs.github.com/en/copilot/reference/hooks-configuration
---

# Hook Valid Event Types

Hook event keys in `.github/hooks/*.json` MUST use a recognized Copilot event type name. The Copilot hooks reference accepts both the camelCase form (`sessionStart`, `preToolUse`, `userPromptSubmitted`, …) and its PascalCase alias (`SessionStart`, `PreToolUse`, `UserPromptSubmit`, …) — either casing fires the hook. An unrecognized name in neither list is silently ignored, so the hook never fires.

## Antipatterns

- **Made-up casing.** Writing `OnToolUse` or `on_tool_use` — neither the camelCase nor the PascalCase form.
- **Cross-agent event names.** Using an event name Copilot does not document (e.g. another agent's hook vocabulary).
- **Deprecated event names.** Using event names from older versions that have been renamed or removed.

## Pass / Fail

### Pass

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [{ "type": "command", "bash": "./guard.sh" }]
  }
}
```

### Fail

```json
{
  "version": 1,
  "hooks": {
    "onToolUse": [{ "type": "command", "command": "echo hook" }]
  }
}
```

## Limitations

One structural check reads the `hooks` block of `.github/hooks/*.json`. It reports each event name Copilot does not recognise once, as an error, on the line where that event's first hook starts, however many hooks sit under it. Names are matched exactly in either the camelCase or the PascalCase form, so `pretooluse` and `onToolUse` are reported, and a typo next to a valid event is still caught.

It does not see an event with no hooks under it, or a hooks file that does not parse. Hook content outside the `hooks` key is reported by the `hooks` key check this rule inherits.
