# Unreleased

### Added

### Changed

- A markdown file you name that no agent loads is now checked and scored on its own, without cross-file findings, and no longer gets the broken-link check. A named file that an `@path` line in a Claude Code instruction file reaches is checked as Imported. Antigravity, Cursor, Codex and Copilot do not load a file through an `@path` line, so a file only such a line names is checked on its own. `ails check` says in one line which named files no agent loads, and the report lists them under Standalone.
- With `--agent` or a configured `default_agent`, a file you name that another agent loads is not checked under the chosen agent: `ails check` and MCP `validate` list it as not evaluated, naming an agent your project uses that loads it. In `-f json` the row carries `"reason": "other_agent"` and an `"agent"` field.
- An agent `config.yml` whose `at_path_imports` value is not the quoted text `"yes"` or `"no"` now stops the run with a message naming the file and the allowed values.

### Fixed

- MCP `validate` on a `CLAUDE.md` that is a link to another file checks it as the main instruction file, with the same findings as `ails check`.
- A symlinked instruction file inside your project gets its broken-link and other path findings once, under the file it links to, instead of a second time under the link's name.
- MCP `validate` with files among its `targets` gives the same findings `ails check` gives for those targets.

### Removed

### Internal
