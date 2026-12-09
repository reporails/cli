# Unreleased

### Added

### Changed

- Named files in the same folder that no agent loads are now checked for overlap with each other, so near-identical prompts or templates are reported; each file's own score is unchanged.
- Server diagnostics now require reporails 0.6.10 or newer. An older version gets a message asking you to run `ails update`, and its local checks still report.
- More agent files are recognised:
  - Codex: system hooks (`/etc/codex/hooks.json`, `%ProgramData%\OpenAI\Codex\hooks.json`), profile configs (`~/.codex/<profile>.config.toml`), and the managed config on Windows (`~/.codex/managed_config.toml`).
  - Copilot: user agents written as plain `.md` in `~/.copilot/agents/`.
  - Antigravity: skills in the legacy `.agent/skills/`, `~/.gemini/skills/`, `~/.gemini/antigravity/skills/` and installed plugins, plus `~/.gemini/config/config.json`.

### Fixed

- A named file no agent loads now gets the content findings an instruction file gets on its own, whether it is named alone or in a folder, on `ails check` and on the MCP `validate` tool; findings that depend on other files, such as broken links, stay off it, apart from overlap with the other named files in its folder. A project's own rule packages that apply to every agent also report on it.
- The notice on a named file no agent loads says "checked" only when that file's content checks ran, and otherwise says its content checks did not run.
- The notice on a named file no agent loads now says it was scored only when the run received a score, and otherwise says the file was checked without a score.
- A named file no agent loads now shows in the text report even when it has no findings: its card in the Standalone section, and a Standalone row among the summary's group rows.
- The text summary's Findings line now gives the same total as `-f json` `stats.total_findings`, and says how many of them are listed beside the folded documentation conventions (`49 total · 11 listed · 38 documentation conventions not present`); each group row in the summary counts the findings its section lists.
- With `ails check <file> --heal`, the missing-section suggestions for a named file no agent loads name that file, instead of another project file or "no main instruction file".
- In the x-ray graph, file cards no longer cover the tool lanes or their labels, whatever number of tool kinds are tracked, and the graph shrinks to fit its column and scrolls sideways inside it only when there are too many tool kinds to fit.
- In the x-ray graph, the labels of repeated failures stay clear of the cards.
- In the x-ray right column, the own-context row shows its whole name, with how its size was measured on the line below it.
- In the x-ray details, text wraps between words instead of breaking inside one.
- In the x-ray header, a long agent name ends with an ellipsis instead of being cut off.
- In the x-ray details, the close button stays visible on narrower windows.
- In the x-ray graph, station dots stay easy to click when the graph is zoomed out to fit.
- In the x-ray graph, a no-activity or failure label with no room shows a short form or nothing, and its full text on hover, instead of covering a card.
- When the text summary prints rows (two or more), it has a row for every group the report lists, a Config group of settings files included, in the order the groups are printed, so its rows add up to the listed findings. A group with no score shows `not scored` with its finding count, lined up with the scored rows; the Referenced group never shows a score, in text or in `-f json`. The `-f json` `surface_health` list now has an entry for every group too, with no score for a group that has none.
- A Copilot `.github/copilot-instructions.md` now shows under Main, not Nested. A Cursor `.mdc` file and a `.github/instructions/*.instructions.md` file now show under Rules, not Files.
- The Scope `capabilities:` line now names files the way the report's sections do, so it no longer reads `1 nested` or `1 file` beside a Main or Rules section.
- The per-file rows of a listing line up their finding counts when one of them is `not scored`.
- A hook under an event name your agent does not recognise is now an error for Claude Code, Codex, Cursor, Copilot and Antigravity (`CLAUDE:S:0005`, `CODEX:S:0003`, `CURSOR:S:0002`, `COPILOT:S:0003`, `ANTIGRAVITY:S:0001`), since the agent ignores that hook and it never runs: each misspelled event is reported once, at its first hook (once in each named hook for Antigravity), names are matched exactly, and on a paid plan the fix is a step of the remediation workflow. A Codex `config.toml` holding a `[hooks]` table counts as the project using hooks for the capability level, as `.codex/hooks.json` does. An Antigravity `hooks.json` written as Antigravity documents it, with each event under a named hook, no longer gets a "found outside a hooks key" warning; an event written at the top level of the file, which Antigravity ignores, is reported instead.
- A Claude Code hook under the `PreSkillShellCommand` event is no longer reported as an unrecognised event (`CLAUDE:S:0005`).
- Cursor sub-agents are now found in `.grok/agents/` and `~/.grok/agents/`, beside `.cursor/agents/` and `.claude/agents/`, and no longer in `.codex/agents/`, which Cursor does not load.
- Files in `.gemini/agents/` and `~/.gemini/agents/` are no longer checked as Antigravity sub-agents, since Antigravity does not load them; its sub-agents are read from `.agents/agents/` and `~/.gemini/config/agents/`.

### Removed

### Internal

- The unit suite and the end-to-end scenarios pass on Windows and on any checkout without the mapper model: tests that drive the maintainer shell scripts are skipped on Windows, the call-shape checks no longer crash a test worker, and scenarios that read the model-backed notice run only where the model is present.
- `qa_fast` runs only the tests that check the files a change touches, and says so when a changed file has no test naming it and every suite runs instead. `poe test_markers` fails a test or scenario that names no source file or area, a name that points at a missing file or one outside the source folders, a lane set on a single parametrized case, and any source file, script or git hook that no test names unless it is on a baseline that may only shrink; a test file git ignores names nothing, so a fresh checkout gets the same verdict.
- A test run started from a git hook no longer writes into the repository the hook ran for; each test project keeps its own git settings.
- The end-to-end scenarios never contact the hosted diagnostics service: like the unit tests, they ignore every `AILS_*` setting in the developer's environment.
- The `qa_fast` gate runs only the tests a change reaches (`poe test_changed`), always runs the architecture tests for a source change, and says when a change it cannot map falls back to whole suites (unit, integration, smoke or every end-to-end feature); the full suite still runs at the release gate. End-to-end scenarios can be picked by feature and line; the first line of a scenario outline picks every example of it.
- The `qa_fast` gate fails a new test that can pass without checking anything: an assert that only runs under a condition, loop, `try` handler or `match` case, a check over a collection never shown to be non-empty, a skip from inside the test body (however it is spelled), or a fixture prompt carrying an unrelated dead link. Existing cases are listed in a baseline that may only shrink, and the gate fails when the baseline still allows more than the suite now has.
- The test instructions (`tests/CLAUDE.md`) require a fixture to carry only its own trigger, an assertion to check the guarantee's own evidence, and a guard to be shown failing when only its own step is broken. The `qa_fast` gate fails a test that asserts under a condition or skips from inside its body, and a fixture carrying an unrelated dead link; whether an assertion checks the guarantee's own evidence, and whether a guard fails on its own step alone, rest on review.
- The tests for checking a named file now fail when the file's own findings are missing, instead of passing on any finding for that file.
- Every test run now checks, in text, JSON, `github` and MCP, that each expected file is actually checked and that the service's findings reach every format, including for a named file, a folder, a file no agent loads and a file outside the project; the recorded requests are matched on the same paths the client sends them to.
- The test run never starts or stops a local service: it uses one that answers at the configured address and loudly skips the scenarios that need one when none does. Scenarios that need the bundled model skip loudly without it instead of failing.
- A test run that is cut short no longer leaves background processes holding memory for half an hour; they stop on their own after a minute idle.
- The unit and integration tests are cut to a much smaller set, chosen module by module with planted-bug runs; their fixtures use neutral names.
- The record of those runs is committed under `tests/proof/`: per module, the planted bugs each test tier caught before and after the cut, and every kept test with why it stays.
- A release is checked locally against the same checks CI runs, and is refused when its version has no section in `CHANGELOG.md`. The checks that need the bundled model refuse to run without it instead of passing, and the full check fits one machine's memory. After a failed check, the next run first re-runs the tests that failed or were never reached.
- The scenario coverage map now records the lines the x-ray page server runs: a test scenario stops its x-ray page server gracefully, and forces it only if it is still running after ten seconds (a stopped server that is not yet reaped counts as gone).
- The scenario coverage map is built in a few shared parallel test processes instead of one process per scenario, so the whole map builds in minutes where it used to stop at the 30-minute limit.
- The scenario coverage map's tests pass on Windows, where the cases that need POSIX process groups are skipped, and the build-deadline test fails within 30 seconds when the deadline stops working instead of hanging until the suite's limit.
- The `qa_fast` gate passes again on this release line: every module stays within the code-structure limits, and the test-tag baseline lists only files still missing a test.
- The test suite again checks that a test run started from a git hook leaves the repository's own git settings alone, and the test-trimming tool always keeps that check.
- Each architecture check's description now states everything it rejects and every case it is known to miss, and a code comment no longer names a function that is gone.
- The x-ray page's end-to-end scenarios now fill both file-card columns, track up to eight tool kinds, and check at 1280 and 1920 px that no text is cut without an ellipsis, no word splits mid-word and no card covers another card, a track or a label, in every kind of details the page opens; each new check fails on the layout it guards, including a no-activity label over a card.
