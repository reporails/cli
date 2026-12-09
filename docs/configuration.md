---
title: "Configuration"
description: "Disabling rules, project / global config, exclude paths"
version: "0.6.11"
last_updated: 2026-10-14
---

# Configuration

Reporails *provides* two configuration surfaces: global (per-user) and project (per-repo). Global supplies the defaults and project overrides them per-repo: a single-value setting takes the project value, and a list setting combines both files.

A config file that cannot be read (a YAML syntax error, a file that is not a mapping, a file that is not UTF-8) stops `ails check` with an error naming the file, the line and the problem, and exit code 2; `ails config` and the MCP `validate` tool report the same error. Nothing runs on defaults in its place. This holds for `.ails/config.yml`, `.ails/config.local.yml` and `~/.reporails/config.yml`.

## Project config — `.ails/config.yml`

Lives at the root of your repo.

```yaml
default_agent: claude              # Which agent's rules to run by default
exclude_dirs: [examples]           # Extra folders to skip during discovery: a name, or a path from the project root (added to the built-in defaults below)
disabled_rules: [CORE:C:0010]      # Rule IDs to disable entirely
heal_exclude: ["archive/**"]       # Files that are still checked and scored, but that heal never rewrites
```

Set values from the command line instead of editing the file:

> Running these in the `PROJECT_ROOT`

```bash
ails config set default_agent claude
ails config set exclude_dirs examples,third_party
```

### Built-in directory excludes

Reporails always skips these directory names during discovery, no matter where they appear in the tree. Without these defaults, the scan would descend into vendored trees and build output and pick up third-party instruction files (e.g. a `CLAUDE.md` shipped inside `node_modules/<pkg>/`) you didn't author:

| Category     | Directory names                                                                              |
|--------------|----------------------------------------------------------------------------------------------|
| VCS          | `.git`, `.svn`, `.hg`                                                                        |
| Python       | `__pycache__`, `.venv`, `venv`, `.env`, `.mypy_cache`, `.ruff_cache`, `.pytest_cache`        |
| JS / TS      | `node_modules`                                                                               |
| Build output | `dist`, `build`, `target`, `out`                                                             |
| Data         | `data`, `datasets`                                                                           |
| Vendored     | `vendor`                                                                                     |
| IDE / OS     | `.idea`                                                                                      |

Anything you add to `exclude_dirs` is *additional* — the built-ins always apply.

When your project is a git repository, a separate repository inside it is skipped as well: a folder with its own `.git` folder (a repository you cloned into the project) or a git worktree (such as the ones Claude Code keeps under `.claude/worktrees/`). Its instruction files belong to that repository, not yours; run `ails check <folder>` to check it on its own. Git submodules are part of your project and are checked, and so is a skill or agent you cloned into your own `.claude/skills/` or `.claude/agents/` folder.

## Global config — `~/.reporails/config.yml`

Applies to every project.

```yaml
default_agent: claude
```

The global file accepts the fields `.ails/config.yml` does (`disabled_rules`, `exclude_dirs`, `exclude_files`, `rule_thresholds`, `generic_scanning`, and more) except `heal_exclude`, which only the project files carry — the two files are combined, and the project file wins where both set the same thing. List settings (`disabled_rules`, `exclude_dirs`, `exclude_files`, `packages`) are combined: a global file that disables one rule and a project file that disables another disable both. Settings that hold a single value (`default_agent`, `generic_scanning`) take the project value when the project sets one. Keyed settings (`rule_thresholds`, `agents`, `surfaces`) are merged key by key, with the project value replacing the global one for the same key.

Set values from the command line:

```bash
ails config set --global default_agent claude
```

For a single-value setting the project value wins. So if global says `default_agent: claude` and the repo's `.ails/config.yml` says `default_agent: cursor`, that repo runs the Cursor rule set.

## Environment variables

| Variable             | What it does                                                                                                                                      |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AILS_PLUGIN_SOURCE` | Where `ails install` adds the reporails plugin from, for Claude Code and Codex. A local folder or `owner/repo`; unset, it is `reporails/plugin`. |
| `AILS_NO_PROMO`      | Set to any value except 0, false, no or off to hide announcements from reporails, the same as `ails check --no-promo`. Messages about your account still show.                    |

## Model cache

Reporails analyzes your instructions with a bundled model that is **not** shipped inside the package — it is downloaded once, on the first run that needs it, into `~/.reporails/cache/models/`. Because the cache lives in your home directory (not the ephemeral `npx` package cache), the ~275 MB download happens once per machine and survives every `npx` cold start; a fresh `npx` re-pulls only the small package. Every run after the first is silent and offline.

The first run needs network access. If it cannot reach the download host, `ails check` stops with a clear error and exit code 2 and leaves nothing half-downloaded behind. `ails check` starts the download only when there are instruction files to check (the MCP server starts it when it launches), and a slow connection is not cut off by the check's time limit. Checks started at the same time download the model once. Every downloaded file is verified before it is used. If a model file later goes missing, the next run restores it and downloads only what it needs. The cache keeps the current and the previous model version. To fetch from your own mirror or an internal cache, point the download at it:

```bash
export AILS_MODEL_URL="https://mirror.example.com/reporails-model"
```

`AILS_MODEL_URL` is the base URL; Reporails appends each model file's name to it, flattening any `/` in the file's own path to `__`, so a mirror serves one flat directory. To build one, run a check once on a machine that can reach the default host, then copy every file under `~/.reporails/cache/models/<version>/` to the mirror, naming each file by its path inside that folder with every `/` replaced by `__`. Unset, the model downloads from `https://models.reporails.com` — allow that host through a firewall or proxy for the first run. When you are signed in (`ails login` or `AILS_API_KEY`), that download carries your API key. While you are signed in, an `AILS_MODEL_URL` host that your sign-in may not be sent to (see [Authentication](#authentication)) stops the download with an error naming it.

To never download, set `AILS_MODEL_OFFLINE=1` (any value except 0, false, no or off turns it on). Reporails then uses a model already on disk and, without one, runs without the content checks.

`AILS_OFFLINE=1`, or `ails check --offline`, goes further: no network call at all. The model is never downloaded, the server analysis does not run, and the summary says so; only the local checks run.

### Caching the model in CI

A CI job starts on a fresh machine with an empty home directory, so without a cache every run downloads the model again (~275 MB). With a cache, later runs restore the model from your CI's cache storage and do not contact the Reporails download host at all.

**With the [GitHub Action](#github-action)** there is nothing to set up. The action:

- downloads the model on the first run and saves it in the repository's Actions cache;
- restores it on every later run on the same runner OS, until a CLI update brings a new model;
- saves it even when the check fails, for example on `strict` findings;
- keeps it apart from the per-file analysis, so editing instruction files never saves the model again.

**The model still downloads**, even with a cache, on:

- the first run in a repository, and the first run after a CLI update that brings a new model;
- jobs that start together before any of them has saved the model — each downloads once;
- a run after GitHub has dropped the cached copy. GitHub removes an entry that has not been used for a week, and a run can only use entries saved on its own branch, its pull request's base branch, or the default branch, so a new branch downloads once unless the model is already saved on one of those.

**In a workflow that runs `ails` directly**, cache `~/.reporails/cache/models` yourself. Pin the CLI version and use it in the cache key: the model changes only when a new CLI release brings a new model version, so most version bumps restore the same cached model and an occasional one downloads it once and caches it again.

```yaml
env:
  REPORAILS_VERSION: "0.6.11"
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-python@v5
    with:
      python-version: "3.12"
  - run: pip install "reporails-cli==${{ env.REPORAILS_VERSION }}"
  - uses: actions/cache@v4
    with:
      path: ~/.reporails/cache/models
      key: reporails-model-${{ runner.os }}-${{ env.REPORAILS_VERSION }}
  - run: ails check
```

Install a pinned version as shown (or `uvx --from "reporails-cli==<version>" ails check` where `uv` is set up). A pinned `npx @reporails/cli@<version>` or `npm install -g @reporails/cli@<version>` runs exactly that version from 0.6.5 on (earlier npm releases ran the latest release whatever version was named), so it can key the cache too; a bare `npx @reporails/cli` runs the latest release unless a copy is installed globally or in the project, where npx runs that copy. `actions/cache` saves only when the job succeeds: a job that fails on `ails check --strict` findings saves nothing, and the next run downloads the model again. The GitHub Action keeps the model even when the check fails.

When `ails` downloads the model inside GitHub Actions, it prints a line pointing to this section.

## Clearing the stored maps

`ails check` keeps the maps it produces under `~/.reporails/cache/`, so a repeat run on unchanged files is fast. They renew themselves when the version, the rules or the model change. To rule the stored maps out as the cause of a result, or to get their disk space back, run:

```bash
ails cache clear
```

It stops the background analysis daemon, removes the stored maps and prints the space freed; with nothing stored it says so and exits 0. The downloaded model, your config files, your sign-in and your rule packages stay. The next `ails check` maps from scratch and gives the same findings.

If the daemon is still busy with a check in another terminal, `ails cache clear` removes nothing, says the daemon is still running and exits 1; run it again once that check finishes. A stored map it cannot remove (a folder you cannot write to, say) is named on its own line, the rest is cleared, and it exits 1. A stored map folder that is a link to somewhere else loses only the link; what it points to stays.

## Rule packages

A rule package is a folder of your own rules, laid out like the bundled ones: one folder per rule, each holding a `rule.md` and, for rules with checks, a `checks.yml`.

Put the package at `.ails/packages/<name>/` in your project, or at `~/.reporails/packages/<name>/` to share it across projects. When both exist for the same name, the project one is used. Then list its name under `packages:` in `.ails/config.yml` or in the global config:

```yaml
# PROJECT_ROOT/.ails/config.yml
packages:
  - mypack
```

The package's rules run alongside the bundled rules. A package rule must use an ID no bundled rule uses, under its own prefix (`MYPACK:S:0001`); one that reuses a bundled rule's ID stops the run with an error naming it. `disabled_rules` turns package rules off like any other rule. A package listed under `packages:` that is found in neither folder stops the run with an error naming the package and both folders.

## Disabling rules

The single most common config change is disabling rules you disagree with:

```yaml
# PROJECT_ROOT/.ails/config.yml
disabled_rules:
  - CORE:C:0010   # Build And Test Commands
  - CORE:S:0005   # Identity Fields In Frontmatter
```

A disabled rule is off for every check that reports it: the file and structure checks, the checks on each instruction (such as `CORE:E:0003` for a code name without backticks or bold on an instruction) and what the server sends (its findings, the per-file counts on a free plan, and the cross-file repetitions and overlaps). A rule your agent's rule set leaves out is not reported either.

Browse the full rule reference at [reporails.com/rules](https://reporails.com/rules) to look up each rule's body and pass / fail examples before disabling — disabling is the right call when the rule's intent doesn't fit your project; complying is the right call when the intent matches but you weren't reaching it. `ails explain CORE:C:0010` shows the rule body inline from the CLI when you already know the ID.

## Suppressing one finding on one line

`disabled_rules` turns a rule off everywhere. When a single line is an intentional, reviewed exception but the rule is still worth running everywhere else, mark just that line with an inline directive instead:

```markdown
## Always run the tests before committing  <!-- ails-disable-line CORE:C:0047 -->
```

The directive is an HTML comment, so it stays invisible when the file renders. It suppresses **only** the named rule **only** on its own line — the same rule still fires on every other line, and other rules on the annotated line still fire. Name several rules with a space- or comma-separated list:

```markdown
Some heading line  <!-- ails-disable-line CORE:C:0047, CORE:C:0042 -->
```

Use the rule ID shown next to the finding in `ails check` output (e.g. `CORE:C:0047`); the rule's slug works too. A directive that names no rule suppresses nothing — suppression is always targeted, so it stays auditable in review. The directive text never affects how the rest of the line is analyzed.

## Excluding directories

`exclude_dirs` is a list of folders, each written as a folder name or a folder path:

- A value without a `/` (`examples`) is a folder *name*: every folder with that name is skipped, no matter where it appears.
- A value with a `/` (`.claude/rules`, `./docs`, `/docs`, `docs/.`) is a folder *path* from the project root: only that folder is skipped. `./docs` and `/docs` both mean the `docs` folder at the root, not a `docs` folder deeper down.
- A trailing `/` is ignored, so `docs/` is the name `docs`. An absolute path inside the project is read from the project root.
- `[` and `]` are ordinary characters, so `[slug]` and `app/[id]` name those folders.
- A value holding `*`, `?`, a backslash or a `..` step is not a folder and stops the run with an error that names where the value came from. For file patterns use `exclude_files` / `--exclude-files` (below).

The scan does not go into a folder you leave out, whether you gave it as a name or as a path, nor into a symlink that points inside one. The one exception is a left-out folder that holds a file you name on the command line: the scan enters it so that file can be checked, and everything else in it stays left out. The setting exists because the discovery walk scans every directory looking for instruction files — without an exclude list it would descend into vendored trees (`node_modules`, `vendor/`), build output (`dist/`, `target/`), and data dumps (`data/`), surfacing third-party `CLAUDE.md` / `AGENTS.md` files you didn't author and slowing the scan.

The [built-in list above](#built-in-directory-excludes) already covers the common cases. Add to `exclude_dirs` only when your project has a non-standard tree:

```yaml
exclude_dirs:
  - examples
  - third_party
```

For one-off runs, pass `--exclude-dirs` on the command line:

```bash
ails check --exclude-dirs examples --exclude-dirs third_party
```

A project over the atom cap gets a ready `--exclude-dirs` command with its refusal: it names the densest folders and the folders to leave out so the rest is checked and scored. Excluded folders are not checked.

Whenever you leave folders or files out — with `--exclude-dirs`, `--exclude-files` or the `exclude_dirs` / `exclude_files` settings — the summary names them on an `Excluded` line under the score, because the score then covers only the rest of the project. The built-in excludes above are not listed. Flags add to the settings: `--exclude-dirs` joins `exclude_dirs` and `--exclude-files` joins `exclude_files`; neither replaces the other.

Text that a checked file pulls in with `@path` from a file you left out still counts inside the file that imports it, and the `Excluded` line then ends with `; imported text in checked files still counts`. With `generic_scanning: true`, a left-out file is not checked through an `@` import or a link either. A capability you leave out, by folder name (`--exclude-dirs skills`) or by file pattern (`--exclude-files '.claude/skills/**'`), is not counted as present, so it does not raise your level; a file you name on the command line still counts.

## Excluding individual files

`exclude_files` targets *specific files* rather than directory names. Each entry is a glob matched against the file path **relative to the project root**, so you can name an exact file, files one level down, or any file by basename:

```yaml
# PROJECT_ROOT/.ails/config.yml
exclude_files:
  - .claude/agents/reviewer.md # that exact file
  - .claude/skills/*/SKILL.md # each skill's SKILL.md (one level down)
  - "**/reviewer.md"         # any reviewer.md, anywhere
```

The common case is a project that symlinks coding-agent harness artifacts (skills, agents, rules) in from another repo. Those files are authored and linted where they live, so scoring them here just adds noise — list their paths under `exclude_files` to drop them. Selection is by path, not by "is a symlink", because symlinks are also used legitimately (e.g. `CLAUDE.md → AGENTS.md`).

Patterns use [`pathlib` glob semantics](https://docs.python.org/3/library/pathlib.html#pathlib.PurePath.match): each `*` and `**` segment matches **exactly one** path component — it is *not* a recursive `git`-style globstar. So a pattern matches at a fixed depth: `.claude/skills/*/SKILL.md` and `.claude/skills/**/*` both reach files exactly one directory below `skills/`, not files nested deeper. To cover several depths, list one pattern per depth. This matches the convention the `surfaces` include / exclude patterns already use.

A bare `**` or `**/*` matches *every* file in the project — it drops all instruction files and the scan exits with `No instruction files found`. Always anchor the pattern to a path prefix (`.claude/skills/...`).

For one-off runs, pass `--exclude-files`:

```bash
ails check --exclude-files ".claude/skills/**/*" --exclude-files ".claude/agents/reviewer.md"
```

Explicitly targeting an excluded file still scans it — `ails check ./.claude/agents/reviewer.md` overrides the exclusion, since exclusion only applies to discovery. A file or capability you name on the command line is checked even inside a left-out folder, and it is no longer listed under `Excluded`.

## Keeping heal off a file

`heal_exclude` keeps the rewrite off files you want checked but never changed, such as an archived copy of an instruction file. Each entry is a glob matched against the file path **relative to the project root**; `**` spans any number of folders. A bare file name matches only at the project root, so `CLAUDE.md` leaves a `CLAUDE.md` in a subfolder alone; write `**/CLAUDE.md` to match that name at any depth.

```yaml
# PROJECT_ROOT/.ails/config.yml
heal_exclude:
  - "archive/**"             # everything under archive/
  - docs/legacy/CLAUDE.md    # that exact file
  - "**/CHANGELOG.md"        # that name at any depth
```

The file is still checked and scored: its findings, its score and the project score do not change. `ails check --heal` leaves the file unchanged. Its findings are not offered for a rewrite; they are listed instead, with the reason `excluded` and the files they sit in, as paths relative to the project root. Only `.ails/config.yml` and `.ails/config.local.yml` in the project are read for this key; a `heal_exclude` in `~/.reporails/config.yml` has no effect.

To leave a file out of checking altogether, use `exclude_files` above.

## Per-surface include / exclude

Each agent has a set of *surfaces* — `main` (the primary instruction file), `nested_context` (subdirectory variants), `rules`, `skills`, `agents`, etc. The `surfaces` key lets you adjust the glob patterns each surface scans, without modifying the bundled framework configs:

```yaml
# .ails/config.yml
surfaces:
  cursor.rules:
    exclude: ["**/draft/**"]            # drop matches under draft/ from Cursor rules
  claude.skills:
    include: [".github/skills/**/SKILL.md"]   # also scan .github/skills/ for Claude
  codex.main:
    exclude: ["**/legacy/AGENTS.md"]    # drop legacy AGENTS.md from Codex's main candidates
```

Keys are `<agent_id>.<file_type>` (e.g. `cursor.rules`, `claude.main`, `codex.nested_context`). Each entry may set:

- `include`: additional glob patterns to scan **on top of** the agent's bundled patterns.
- `exclude`: glob patterns whose matches are dropped from the surface's results.

Patterns match relative to the project root (the directory you ran `ails check` from).

## Codex fallback filenames

Codex supports `project_doc_fallback_filenames` in its own `~/.codex/config.toml` to recognize alternative instruction filenames (e.g. `TEAM_GUIDE.md`, `.agents.md`). Reading that user-home config from the validator is fragile — CI users have different homes — so Reporails reads the same setting from the project's own `.ails/config.yml`:

```yaml
# .ails/config.yml
agents:
  codex:
    fallback_filenames: ["TEAM_GUIDE.md", ".agents.md"]
```

A fallback file is checked where Codex reads it: in a directory that has no `AGENTS.md` (and no `AGENTS.override.md`), at the project root or in a subfolder. There it classifies the same way an `AGENTS.md` in that directory would and picks up the same rules. A fallback file that sits beside an `AGENTS.md` is not read by Codex, so it is not checked.

## Local overrides — `.ails/config.local.yml`

Personal or CI-specific config that should not be committed goes in `.ails/config.local.yml`. The file is layered on top of `.ails/config.yml`:

- Object keys merge recursively.
- Array keys extend (the local list is appended to the committed list).
- Scalar keys are replaced.

```yaml
# .ails/config.local.yml — gitignored
surfaces:
  claude.main:
    exclude: ["**/legacy/CLAUDE.md"]    # I personally don't care about legacy/
```

When `ails config set …` writes `.ails/config.yml`, it also writes `.ails/.gitignore` listing `config.local.yml` and `.gitignore` itself — the gitignore is per-machine scaffolding (recreated on the next `ails config set`) and doesn't need to be committed. If you create `.ails/` manually, add the two lines yourself:

```
# .ails/.gitignore
.gitignore
config.local.yml
```

## Per-rule thresholds

Some rules ship with a built-in `min_lines` gate so small files do not get flagged for issues that only matter at scale. For example, `CORE:S:0013 scope-fields-in-frontmatter` ships with `min_lines: 30` — a 5-line rule file won't fail it. You can raise or lower the threshold per project under `rule_thresholds`:

```yaml
# .ails/config.yml
rule_thresholds:
  CORE:S:0013:
    min_lines: 50            # require 50+ lines before this rule fires
```

Any deterministic check that declares a `min_lines:` entry in its `checks.yml` can be tuned this way — see `ails explain <rule_id>` for which rules expose the gate.

## Generic-class scanning (opt-in)

By default, `ails check` only validates files that match one of the agent's declared instruction-file patterns. Set `generic_scanning: true` to extend coverage to any reachable Markdown file:

```yaml
# .ails/config.yml
generic_scanning: true
```

When on, the discovery walker follows links out of classified files (bounded depth, cycle-safe, tree-bound), and distinguishes two kinds of reached file by *how* they were reached:

- **`@`-import-reached** files (`file_type: generic`) — pulled in by an `@`-import directive. The agent eagerly auto-loads these, so Reporails does too: they are scored and shown under an `Imported` surface that counts toward the Quality score.
- **Markdown-link-reached** files (`[text](path)`, `file_type: referenced`) — discoverable but not loaded. The agent only reads them if it chooses to follow the link, so Reporails surfaces them in a labeled `Referenced` findings panel only: no score bar, and not counted in the headline.

Structural and formatting rules still fire on both kinds; main-shape rules (tech stack, MCP docs) do not. Default is off so anonymous tryouts against third-party repos stay quiet.

A markdown file you name on the command line is classed the same way with the setting on or off: one an `@` import reaches is `Imported`, and one no agent loads and no `@` import reaches is checked on its own (and scored when the run returns a score), under a `Standalone` panel, without cross-file findings or the broken-link check, even when a markdown link reaches it.

## Strict mode and minimum score

By default, `ails check` always exits 0 (so it doesn't break workflows). To make it exit non-zero on any finding:

```bash
ails check --strict
```

The CLI does not have a built-in `--min-score` flag. To gate on a minimum score, use the GitHub Action's `min-score` input — it parses the score from the JSON output and runs a post-step gate:

```yaml
- uses: reporails/cli/action@0.6.11
  with:
    strict: "true"            # exit 1 if any rule fires
    min-score: "7.0"          # exit 1 if score < 7.0
```

Outside the action, use `--strict` for a pass/fail gate; for score-based gating, the GitHub Action's `min-score` input is the supported path.

When `min-score` is set, the gate fails CLOSED if the diagnostics server rejected the run, timed out, or was unreachable — `::error::Quality gate cannot run: diagnostics server unavailable (<reason>)`, exit 1 — rather than silently skipping the check on a missing score. It only prints the offline-run warning and exits 0 when there genuinely was no score to gate on (no server call was made at all) and `min-score` was not configured.

## Authentication

The anonymous tier requires no account, and signing in is free. A free account raises your hourly limit from 5 to 100 checks and the payload cap from 2 MB to 5 MB. Signing in also gives you an identity (so you can subscribe and manage the subscription). `ails check --heal` writes fixes on a Pro account only; an anonymous or free run gets the full diagnosis and no changes. Raising the caps and unlocking the full diagnostic detail is what a Pro subscription adds — see [Tiers and Limits](tiers.md).

```bash
ails login        # sign this machine in through your browser
ails logout       # sign this machine out
```

`ails login` prints a link and a short code, opens your browser when it can, and finishes when you approve. The link is valid for 30 seconds; when it runs out, run `ails login` again. One sign-in per machine; it lasts a year. Run again on a signed-in machine, it shows who is signed in and on which plan. `ails logout` signs out only this machine. Your plan (Free or Pro) comes from your account, not the machine.

The page also opens when your coding agent runs `ails login`, for example from the plugin's heal. When `BROWSER` is set, that is the browser it uses, which is how remote editors and containers open the page on your own machine. In CI it never opens.

The sign-in is stored in `~/.reporails/credentials.yml` (`chmod 0600` on POSIX; Windows logs a warning, secure the file manually). When `AILS_API_KEY` is set, it is used instead of the sign-in.

A sign-in goes only to the website it came from, that website's own service (a reporails.com sign-in reaches `https://api.reporails.com` and `https://models.reporails.com`) and this machine (`localhost`, `127.0.0.1`, `::1`); `AILS_API_KEY` counts as a reporails.com key. If `AILS_SERVER_URL`, `AILS_PLATFORM_URL` or `AILS_MODEL_URL` names anywhere else, the command stops before sending anything and names the address: unset the setting, or run `ails logout` then `ails login` at the website that serves it. A sign-in made before 0.6.10 records no website and is not sent anywhere: run `ails login` once to sign in again.

For CI, create an API key on [reporails.com/account](https://reporails.com/account) and add it to your CI provider's secret store. `AILS_API_KEY` is the environment variable the CLI reads, so a job that runs `ails` directly must export the key under that name. Without it the run is anonymous. A GitHub Actions job using the `npm` package:

```yaml
- run: npx @reporails/cli check
  env:
    AILS_API_KEY: ${{ secrets.REPORAILS_API_KEY }}
```

`REPORAILS_API_KEY` is only an example secret name; the secret can be called anything. With the GitHub Action, pass the secret through its `api-key` input instead and the action exports it as `AILS_API_KEY` for you — see the [GitHub Actions section in the README](https://github.com/reporails/cli#readme).

## GitHub Action

`reporails/cli/action` is a composite action that installs the CLI, runs `ails check --format github` (which emits inline annotations plus the same JSON document as `-f json` on its trailing line), and exposes the result. It keeps the analysis model and the per-file analysis between runs, so a later run does not download the model again and re-analyzes only the instruction files that changed. The model is kept even when the check fails, for example on `strict` findings. Every input it accepts:

| Input          | Default | What it does                                                                                      |
|----------------|---------|---------------------------------------------------------------------------------------------------|
| `path`         | `.`     | Path to validate — point it at a subdirectory to scan only that tree.                             |
| `strict`       | `false` | Fail the step on any finding.                                                                     |
| `min-score`    | (empty) | Minimum score (0–10). Fails the step when the run scores below it.                                |
| `agent`        | (empty) | Agent to score against (`claude`, `cursor`, …). Empty resolves from project config, then a generic fallback. |
| `exclude-dir`  | (empty) | Comma-separated directory *names* to skip (e.g. `vendor,dist`), added to the built-in excludes.   |
| `version`      | (empty) | CLI version to install (e.g. `0.6.11`). Empty installs the latest release.                         |
| `from-source`  | `false` | Internal — installs the CLI from a local checkout so the action can test itself. Leave it `false`. |
| `api-key`      | (empty) | Your API key, e.g. `${{ secrets.REPORAILS_API_KEY }}`; the action exports it as `AILS_API_KEY`. Empty runs anonymously. |
| `server-url`   | (empty) | Overrides the diagnostic endpoint. Empty uses production — set it only for a staging deployment.  |

And every output:

| Output       | What it carries                                                                 |
|--------------|-----------------------------------------------------------------------------------|
| `score`      | The Quality score (0–10).                                                        |
| `level`      | The maturity level on the `L0`–`L7` ladder — see [Capability Levels](capability-levels.md). |
| `violations` | Number of findings.                                                              |
| `result`     | The full JSON result, in the shape documented under [Output format](#output-format). |
| `server-status` | `ok`, `offline`, `server-unavailable` or `credential-not-sent` — whether the diagnostics server actually answered this run. `offline` marks a run made with `--offline` or `AILS_OFFLINE=1` over a project with instruction files: there is no score, and the `min-score` gate skips with a warning, with or without a downloaded model. A `min-score` gate fails closed when `server-unavailable`, instead of silently passing on a missing score; `credential-not-sent` means the key may not go to the configured server address, nothing was sent and the step fails naming it. |
| `server-error`  | The rejection/outage reason token (e.g. `rate_limit_exceeded`, `timeout`, `network_error`) when `server-status` is `server-unavailable`. Empty otherwise. |

```yaml
- uses: reporails/cli/action@0.6.11
  id: reporails
  with:
    path: ./packages/api
    api-key: ${{ secrets.REPORAILS_API_KEY }}   # example secret name; exported as AILS_API_KEY
    exclude-dir: "vendor,dist"
    min-score: "7.0"
- run: echo "level=${{ steps.reporails.outputs.level }}"
```

## Output format

Pick output format per-run:

```bash
ails check -f text       # default — human-readable (see the Quick Start in the README for an example)
ails check -f json       # machine-readable JSON
ails check -f github     # GitHub Actions inline annotations
```

JSON output is one object per run, grouping findings under `files` keyed by path, plus aggregate `stats` and (when present) cross-file blocks. Tier-conditional fields are noted below.

```json
{
  "offline": false,
  "server_error": null,
  "tier": "free",
  "quality": 3.2,
  "level": "L3",
  "elapsed_ms": 593.5,
  "notices": [],
  "not_evaluated": [],
  "excluded": {"dirs": [], "files": [], "imported_text_counted": false},
  "files": {
    "CLAUDE.md": {
      "findings": [
        {
          "line": 0,
          "severity": "error",
          "rule": "CORE:S:0024",
          "category": "structure",
          "leverage": "conditional",
          "message": "Unresolved imports: docs/setup.md"
        }
      ],
      "count": 29,
      "regime": { "triage_tier": "..." }
    }
  },
  "stats": { "total_findings": 39, "errors": 2, "warnings": 35, "infos": 2, "cross_file_repetitions": 1, "cross_file_overlaps": 0 },
  "pro": { "count": 6, "errors": 2, "warnings": 3 },
  "cross_file_coordinates": [
    { "file_1": ".claude/rules/git.md", "file_2": "CLAUDE.md", "type": "repetition", "count": 1 }
  ]
}
```

The `severity` values the run *emits* are `error`, `warning`, and `info` — the same vocabulary `stats` aggregates as `errors` / `warnings` / `infos`. A CI filter on the JSON output matches `error` / `warning` / `info`.

What differs by tier — measured on the same two-file fixture (one `CLAUDE.md`, one `.claude/rules/git.md`) at each tier:

| Field                                          | Anonymous | Free (signed in) | Pro |
|-------------------------------------------------|-----------|-------------------|-----|
| `files.<path>.findings[].fix`                    | present only on findings a local deterministic check can fix on its own (3 of 39 findings on the fixture) — the server sends no remedy text to an unpaid tier | same as anonymous (3 of 39) | present on each finding that has a remedy (25 of 45 on the fixture) — not every finding carries one |
| `pro{}` (upgrade-hint summary: `count`, `errors`, `warnings`) | present when the run has hints | present when the run has hints | omitted — Pro receives the findings themselves, so there is nothing to hint at |
| `workflow{}` (ordered remediation plan: `summary`, `escape`, `locations[]`, `listed[]`) | omitted | omitted | present when the server returned one |
| `cross_file_coordinates[]` (which files, how many, no line numbers) | present when the run has cross-file findings | present when the run has cross-file findings | omitted |
| `cross_file[]` (the same pairs, with each finding's line in both files) | omitted | omitted | present when the run has cross-file findings |

Do not key a "is this a paid run?" check off `pro{}` — it is the *upgrade hint* for unpaid runs and is absent on Pro. Read `tier` (`anonymous` / `free` / `pro`; empty (`""`) when the service gave no reply, as on an offline run) instead; `workflow{}` is the paid-only payload. `workflow.locations[]` orders the project's kinds of files to rewrite (each entry carries `order`, `element`, `kind`, `loading`, `files`, `importance`, and its own `findings[]` with `remedy` text); `workflow.listed[]` names every other firing rule and why it needs no rewrite; there is no `workflow.steps[]`.

In every report a run produces, regardless of tier: `offline`, `server_error`, `tier`, `quality`, `level`, `files{}`, `stats`, `top_rules`, `notices`, `not_evaluated`, `excluded`, `elapsed_ms`. `quality` is `null` when no score was computed (an offline run). `server_error` is `null` when the server answered; when the request was rejected, timed out, or failed it carries `{status, error, message, upgrade_url, tier}`, and an `--offline` run carries `error: "offline_requested"` — so a designed offline run and a real outage are distinguishable rather than both reading as "no score". `surface_health[]` has one entry for every group the report lists, including Referenced; `score` is `null` for a group with no score, and always for Referenced. Each entry carries `name`, `score`, `file_count`, `finding_count`, and a per-category `category_breakdown` map. An entry's `type` is `repetition` (one instruction repeated nearly verbatim in two files) or `overlap` (one same-topic line pair of two files that can load together). `stats.cross_file_overlaps` counts the overlapping file pairs. `cross_file[]` and `cross_file_coordinates[]` are tier-exclusive (see the table above) and both are absent when the run has no cross-file findings.

A run the service refuses to serve, or cannot reach, produces no report. Before any file is checked, `--format json` prints one object, `{"error", "message"}`, and the command exits 1. `error` is `server_refused` (the service declined the request; `message` is its reason, such as a rate limit with the time it resets) or `server_unreachable` (no reply; `message` suggests `--offline` or `AILS_OFFLINE=1` for local checks only). None of the report fields above are in that object. `--offline` skips the service check and produces a normal report. `--format github` prints the same `message` as a single `::error::` annotation, and text prints it as one line.

`notices` is a list of short messages about your account, such as a failed payment, Pro ending on a date, Pro having ended, or an announcement. Each entry is `{id, level, text, url, kind}`: `level` is `info` or `warn`, `kind` is `notice` or `promo` (an announcement), and `url` is `""` when there is no link. The list is `[]` when there are no messages. Text output prints warnings on every run and other messages once a day. An announcement shows on every run whatever its level, and `ails check --no-promo` or `AILS_NO_PROMO=1` hides announcements; messages about your account still show. `--format json` and the MCP `validate` reply carry every message (announcements left out when hidden), and `--format github` leaves announcements out of its annotations. If you build on the JSON, show each notice to the user.

`not_evaluated` lists what the run did not check; it is `[]` when everything named was checked and every check finished. Every item has a `kind` and a `reason`. A `check` item, `{kind, rule, file, reason}` with `reason` `timeout`, is a check that ran out of time on a very large file: it reports no finding for that file rather than a guess, so the rule was neither passed nor failed there. A `file` item, `{kind, file, reason}`, is a file or folder you named that was not checked, with an `agent` id added when `reason` is `other_agent` (another agent loads the file). A `capability` item, `{kind, capability, reason}`, is a capability word such as `@skills` with nothing to check (`no_files`) or that the agent does not have (`unknown_capability`). The report carries `format_version` `2`. Text output names the unfinished checks in one line per file under the results.

`excluded` lists what you left out of the run, as `{dirs, files, imported_text_counted}`. `dirs` and `files` are the patterns you pass on the command line (`--exclude-dirs`, `--exclude-files`) joined with `exclude_dirs` and `exclude_files` from your config, sorted and without repeats; neither replaces the other. Both are `[]` when you excluded nothing, and the folders skipped by default (such as `node_modules`) are not listed. A folder name matches that folder at any depth; a value with a `/` (`.claude/rules`) is a folder path from the project root and is listed that way, with a single folder at the root listed as `./docs`; a trailing `/` is ignored. A file or capability you name on the command line is checked even inside a left-out folder. On a run whose targets are all named files, the patterns a named file matches are not listed; a run that also covers a folder or a capability listing lists them. A run of a single file lists none. `imported_text_counted` is `true` when text a checked file imports with `@path` comes from a left-out file (that text still counts inside the importing file), and `false` otherwise. When `dirs` or `files` is non-empty, the score covers only the rest of the project.

Two additive fields enrich the output when the analysis service has data for the run. Both are **additive and backward-compatible** — existing JSON consumers and CI baselines that ignore them keep working unchanged:

- **Per-file `regime`** — a `files.<path>.regime` object with the per-file `triage_tier` token. It is a structural read of the file; it is absent on offline runs (no analysis service).
- **Per-finding `leverage`** (paid runs only) — a `files.<path>.findings[].leverage` value of `gate_mover`, `conditional`, or `cosmetic`, stating how likely clearing the finding is to raise the score: likely, maybe, or unlikely. On a Pro run the value is measured per file: `gate_mover` findings are the ones whose clearing is predicted to move that file's score most, `cosmetic` ones barely move it, and `conditional` ones sit in between. An unpaid or offline run omits the key. The raw `severity` field is unchanged. See [Score Guide → How findings are ordered by score effect](score-guide.md#how-findings-are-ordered-by-score-effect).

GitHub annotations format emits one workflow command per finding so warnings appear inline on the diff in pull requests:

```
::warning file=CLAUDE.md,line=18,title=[CORE%3AC%3A0034]::Missing tech stack declaration — list languages, frameworks, and runtimes
::warning file=CLAUDE.md,line=42,title=[CORE%3AC%3A0027]::Missing MCP documentation — describe MCP server configuration if applicable
```

The rule ID rides in `title` (URL-encoded), not in trailing parentheses, and there is no `col`. A file-level finding (one that applies to the whole file, not one line) carries no `line` key at all.

---

[← Tiers and Limits](tiers.md) · Configuration · [Score Guide →](score-guide.md)
