---
id: CORE:S:0027
slug: hook-valid-event-types
title: Hook Valid Event Types
category: structure
type: deterministic
enforcement_required: true
enforcement_mechanism: hook
severity: high
backed_by: []
match: {type: [config, hooks]}
requires_capability: hooks
---

# Hook Valid Event Types

A config file that holds hook event handlers must place them under a `"hooks"` key. A config file with no hook content, such as a permissions-only settings file, or whose hooks sit in a TOML table, is not reported. This base rule gates hook validation — agent-specific rules (Claude, Codex, Copilot, Cursor, Antigravity) supersede with checks for recognized event names per agent.

## Antipatterns

- **No hooks key.** A config file with hook-related content but no `"hooks"` JSON key.
- **Hooks defined outside config.** Placing hook configuration in instruction files instead of the agent's config file.
- **Empty hooks object.** Including `"hooks": {}` satisfies the presence check but defines no event handlers.

## Pass / Fail

### Pass

```json
{
  "hooks": {
    "PreToolUse": [{ "type": "command", "command": "echo pre" }]
  }
}
```

### Fail

```json
{
  "permissions": { "allow": ["Bash"] }
}
```

## Limitations

Reports a JSON config holding a handler list (a key whose value is a list of objects carrying a `command` key or a `"type": "command"` value, the shape of a hook handler) while holding no `"hooks"` object. Does not validate event type names or read TOML. Agent-specific rules supersede with per-agent event name vocabularies. The check reads the file as text, not as JSON structure, so two shapes are misjudged: a config with no hooks that holds an unrelated list of objects carrying a `command` key is reported, and a config with a correct `"hooks"` object plus a stray handler list elsewhere is not.
