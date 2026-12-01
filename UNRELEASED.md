# Unreleased

### Added

- `ails cache clear` stops the analysis daemon and removes the stored maps, keeping downloaded models, and says how much space it freed; the next `ails check` maps from scratch.

### Changed

- `ails update` that installs a newer version ends by telling you to restart your agent (or its MCP connection), so a reporails server the agent started earlier picks up the new version.
- A repeat `ails check` on an unchanged project runs faster: a file's parsed content is looked up directly instead of searched for, and file patterns and excluded folders are matched with less work per comparison (about 15% less time on a warm check of a mid-sized project).
- The reporails GitHub Action runs on Node.js 24: a workflow that uses it no longer shows GitHub's Node.js 20 deprecation warning for its setup and cache steps.
- A markdown file you name that no agent loads is now checked and scored on its own, without cross-file findings, and no longer gets the broken-link check. A named file that an `@path` line in a Claude Code instruction file reaches is checked as Imported. Antigravity, Cursor, Codex and Copilot do not load a file through an `@path` line, so a file only such a line names is checked on its own. `ails check` says in one line which named files no agent loads, and the report lists them under Standalone.
- With `--agent` or a configured `default_agent`, a file you name that another agent loads is not checked under the chosen agent: `ails check` and MCP `validate` list it as not evaluated, naming an agent your project uses that loads it. In `-f json` the row carries `"reason": "other_agent"` and an `"agent"` field.
- An agent `config.yml` whose `at_path_imports` value is not the quoted text `"yes"` or `"no"` now stops the run with a message naming the file and the allowed values.
- JSON output change: `-f json` and MCP `validate` `not_evaluated` items now share one shape, and `format_version` is `2`. Each item has a `kind` and a `reason`: a `check` item `{kind, rule, file, reason: "timeout"}`, a `file` item `{kind, file, reason}` (with `agent` for `other_agent`), and a `capability` item `{kind, capability, reason}`, so a capability word such as `@skils` is no longer written under `file`. Read `kind` to tell the three apart.
- The MCP `validate` text view no longer ends its status line with `format_version`; the JSON still carries it.
- `ails test` fails, naming the rule and the fixture, when a rule's `match` selects none of its pass fixtures, instead of passing with no findings. On a fail fixture the `match` selects nothing in, the check is shown as not passed with the same reason.
- `ails check --heal` that fixes nothing now says why: no finding has an automatic fix, a fix was put back, or a place below needs a decision.
- The x-ray page stays responsive on long sessions: a refresh with nothing new comes back at once, and the page opens faster on a project with many earlier sessions.
- `ails check` on a rule file in your user-level agent folder, such as `~/.claude/rules/style.md` (a plain file or a link into a dotfiles folder), run from a project folder checks it with that agent's own rules.

### Fixed

- A `.codex/config.toml` or `.codex/hooks.json` in a project subfolder is now checked as Codex reads it when started there: the Codex config and hook checks report on it, and the access-policy check (`CODEX:G:0001`) reports only on the root config. A subfolder `.codex/hooks.json` counts as the project using hooks, so the capability level can rise (for example from L1 to L6). The text report names such a subfolder file by its project-relative path (`svc/.codex/hooks.json`), so it no longer reads as the project-root file.
- `CODEX:S:0003` now reports a hook event name Codex does not recognise in a `config.toml` `[hooks]` table as well as in `.codex/hooks.json`, once per misspelled event at its first hook, including a name with the wrong capitalisation.
- Your sign-in goes only to the website it came from, that website's own service and this machine, and an `AILS_API_KEY` counts as a reporails.com key. A check, the MCP `validate` tool, the x-ray page, the model download and `ails login` pointed anywhere else stop before sending anything and name the address and how to fix it (a refused model download prints `Error: …` and exits 2, and `ails login` reports the sign-in as not confirmed); `ails logout` always revokes the sign-in at the website that issued it whatever `AILS_PLATFORM_URL` says, or names where to revoke it. A sign-in made before this release records no website and stays active until you revoke it on the website it was made at, so sign in again once with `ails login`.
- A reply from the diagnostics server that carries no report now shows as a server error in `ails check` and MCP `validate`, so the GitHub Action's `min-score` gate fails on it instead of skipping as if the run were offline.
- The GitHub Action again skips its `min-score` gate with a warning on a run made with `--offline` or `AILS_OFFLINE=1` over a project with instruction files, with or without a downloaded model (it failed the gate since 0.6.8). Its `server-status` output reads `offline` for such a run, and the step summary no longer calls it a server outage. Any other run with no score that the gate does not fail still skips with a warning, which no longer says "offline run".
- The GitHub Action's step summary names a run the server refused, or one whose key was not sent, as failed with the reason the check gave, instead of a pass.
- A file card on the x-ray page keeps its size and time inside the card, and cuts a longer line with an ellipsis (the full text stays in the tooltip).
- The x-ray page names what a merged pill beside a spine holds, such as "1 hook load · 3 firings", instead of "2 stations".
- `CORE:G:0011` and `CORE:G:0013` no longer report a file git ignores in your project, including a file reached through an `@path` line or through an ignored symlinked folder. A file inside a git submodule does not change how the other files are read. Outside a git repository every file in the project still counts as committed.
- `CORE:G:0015` checks a single very long line (70 KB and more), a long `nc` command included, within its time limit instead of reporting it as not evaluated, and still flags a long `curl -H "Authorization: Bearer …" … @.env` line and `nc host 9 < .env`, also with a flag that takes a number (`nc -w 3 host 9 < .env`).
- `ails check` and `ails test` run the same checks for a rule, including the pattern checks a rule carries from the rule it replaces: each agent's hook rule now reports hook settings placed outside a `"hooks"` key (a config file with no hook settings, or with a TOML `[hooks]` table, gets no such finding), and `ails test -r <rule>` runs those carried checks against the rule's fixtures. A custom check whose id does not start with its rule's id runs under neither command, and `ails test --lint` names it.
- A Copilot project's `.vscode/settings.json` no longer gets hook findings: Copilot loads no hooks from it, so a `launch` configuration or `mcp.inputs` entry is not read as a hook setting. For Copilot, `ails check editor_settings` now names this file, and `ails check config` names the project's Copilot settings files (`.github/copilot/settings.json` and `.github/copilot/settings.local.json`). Every other check of the file is unchanged.
- The x-ray page no longer shows "never fired" for a hook that did fire when its recorded firings carry no time.
- The x-ray page matches a `FileChanged` or `StopFailure` hook's matcher against the values those events report, not against tool names.
- A run in which no file gets a score shows `n/a` for Quality, never `10.0 / 10`.
- `ails check CLAUDE.md` and MCP `validate` with `targets: ["CLAUDE.md"]` show the findings of the files `CLAUDE.md` imports, and with `generic_scanning` on the files it links to, as `ails check .` does.
- MCP `validate` gives the same answer as `ails check` on named targets: a project with no instruction file is listed as not evaluated (`no_markdown`), a folder or file outside the project is checked or listed the same way, and `skills` in a project with several agents and no `default_agent` is refused.
- `ails check ~/.claude/settings.json` checks the file as Claude Code's settings when `~/.claude` holds no `CLAUDE.md`.
- MCP `validate` on a `CLAUDE.md` that is a link to another file checks it as the main instruction file, with the same findings as `ails check`.
- A symlinked instruction file inside your project gets its broken-link and other path findings once, instead of a second time under its other name.
- MCP `validate` with files among its `targets` gives the same findings `ails check` gives for those targets.
- MCP `validate` on a folder inside the project reports the same files and findings as `ails check <folder>`, read under the project's own `.ails/config.yml`.
- MCP `validate` on a file that is not markdown and that no agent loads (a linked `.toml` file, say) lists it as not evaluated (`not_markdown`), as `ails check` does, instead of reporting a "No matching files found" finding.
- A rule that expects text to be present now counts that text when it sits in a file the instruction file imports. For a rule that checks committed files only, an imported file git ignores does not count.
- With `generic_scanning` on, `ails check` and MCP `validate` no longer report a "No matching files found" (`CORE:S:0039`) entry for the project when imported files are checked on their own.
- A symlinked instruction file inside your project has its findings reported under the file it links to when both sit in the same folder depth, also when the link's name sorts first. A root `CLAUDE.md` that links into a subfolder stays your main file, with its findings.
- A file under `~/.claude` that links to a file outside your project and home folder (a dotfiles setup) is reported under its `~/.claude` name again, relative to its user-level folder.
- A check sends the same API key in its server handshake and its lint request, so a sign-in that finishes in another terminal while a check runs no longer gives the two requests different keys.
- `ails test --package` given the rules folder itself, or the same package twice, runs each rule once instead of twice.

### Removed

### Internal

- Structural lint limits hold again on the 0.6.10 code.
- The release gate test follows the PyPI publish action pin, which bundles the same twine.
- The test suite no longer depends on the terminal width of the shell or interpreter that runs it, and the marker check fails a unit test that spies on the real mapper without needing the model, so the suite passes in a checkout without the bundled model; the integration tests read a check's JSON from standard output only, so a notice on standard error no longer breaks them, and a scenario that needs the model to map its project is marked to run only where the model is present.
- A setting, the sign-in or an environment value that changes while a command runs no longer gives two parts of one result different values; command output is otherwise unchanged.
- A finding's file is named the same way in every output (relative to the project, else to the home folder), and an agent's name the same way in every message; command output is otherwise unchanged.
- The test scenarios that need the bundled model skip, and say so, in a checkout without it.
- A test now binds every `python -c` and heredoc call in the release scripts, workflows and the action to the current function signatures, so a signature change no longer breaks the release gate unseen; the release gate, CI and smoke snippets call the model functions with the run they now take.
- The path-key, memory-folder, hook-executable and linked-`CLAUDE.md` tests hold on Windows: a path outside the project is compared as `/`-separated, a memory folder is built under a short temp path, the executable-bit test skips there, and a test link to `docs/main.md` is written with the platform separator.
