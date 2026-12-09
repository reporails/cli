---
title: "Tiers and Limits"
description: "Free vs Pro — what each tier includes"
version: "0.6.11"
last_updated: 2026-10-08
---

# Tiers and Limits

Reporails has two tiers: **Free** and **Pro**.

- **Free** is every user without an active Pro subscription — whether you are anonymous (no account) or signed in with a free account. Both get identical diagnostic detail: the score, every local finding with its line, and per-file counts for the interaction findings. They differ in the hourly limit: 5 an hour without an account, 100 an hour once you sign in with `ails login`. Signing in also raises the payload cap from 2 MB to 5 MB, and also gives you an account for managing your subscription.
- **Pro** is an active paid subscription. It raises the request rate and payload cap and adds what the server works out for your project: which findings to fix first and which to leave alone, and the exact line of every cross-file repetition and topic overlap. The ordered remediation workflow hands these to your coding agent as remedies and checks each file again after your agent rewrites it. The server sends no remedy text to an anonymous or free caller at all — Free gets only the fix text of the local checks, in the diagnosis, and `--heal` writes nothing for it.

The CLI sends your API key (if you have one) with each request; the diagnostic backend resolves your tier from your subscription state and applies the corresponding limits.

## Side by side

| Limit / capability                        | Free (anonymous or signed in) | Pro                                       |
|-------------------------------------------|-------------------------------|-------------------------------------------|
| Account                                   | Optional (`ails login`)  | Subscription via your account page        |
| Hourly request rate                       | 5 / hour signed out, 100 / hour signed in | 1,200 / hour                  |
| Per-request payload cap                   | 2 MB signed out, 5 MB signed in | 20 MB                                     |
| Mechanical and structural rule findings   | Full detail                   | Full detail                               |
| Per-finding rule body and pass / fail     | Full detail                   | Full detail                               |
| Overall score and per-surface scores      | Full detail                   | Full detail                               |
| Remedies for the findings worth fixing    | None from the server — only the fix text of the local checks (e.g. wrapping a bare name in backticks), shown in the diagnosis | Yes                                       |
| Ranking findings by impact                | — (findings listed without a grade) | Yes — findings carry an impact grade; inline-formatting findings (backticks, bold, italics) are listed without one |
| Remediation workflow                      | —                             | Ordered, step-by-step fix plan            |
| Cross-file / interaction findings         | Which files + counts          | Full detail (file, line, remedy)                |
| Apply fixes (`ails check --heal`) | No — anonymous and free get the full diagnosis and no writes | Yes         |
| Rewrite instruction files in your agent (`/reporails:ails heal`) | —       | Yes                                       |

Free gives you the diagnosis: the score, every local finding with its line, per-file counts for the interaction findings, with the fix text of the local checks; writing fixes with `--heal` needs Pro. Pro adds the remedies for the findings worth fixing and the composable remediation workflow — the ordered procedure your coding agent runs to fix the files.

On Free the fix text of the local checks, and on Pro the remedies and the workflow, reach your coding agent through the MCP `validate` tool and appear in `ails check -f json`. The terminal output lists findings, not fixes. Rewriting your instruction files runs in your coding agent: `ails install` adds the reporails plugin, then `/reporails:ails heal` in Claude Code (in other agents, ask your agent to run the reporails heal). `ails check --heal` in the terminal writes the fixes the server lists on a Pro account; a free or anonymous run gets the diagnosis and no changes.

## What the limits mean in practice

**Hourly request rate.** Each `ails check` run counts as one request. The free limit covers everyday use — five runs per hour without an account is enough to iterate while editing a single file, and a free account's 100 runs per hour covers a busy day of editing and agent loops. Once you cross the limit, the response is a `429 rate_limit_exceeded` with a call-to-action: anonymous is pointed at `ails login` (100 an hour) and then at Pro (1,200 an hour); a signed-in free user is pointed straight at upgrading to Pro. Without Pro, the files checked also count toward 1,000 files an hour, signed in or not, so a project of more than 10 instruction files reaches that budget before the 100th run; the refusal then names the hourly file budget.

After a `429`, the CLI waits for your limit to reset before contacting the server again: every run in the meantime shows the same limit message, with the "Try again in ~N min" countdown. This keeps watchers, hooks, and agent loops that re-run `ails check` from hammering a limit that is already spent. Signing in with `ails login` applies your account's limit straight away.

`ails check`, the MCP `validate` tool and opening `ails xray` ask the service whether your allowance has room before they read your files or download the model. When this hour's allowance is spent, the run stops right away with the same pointer and the time the allowance resets, so a spent CI job does no local work. Parallel jobs can pass that question together and still reach the limit, which then shows the `429` message above.

**Per-request payload cap.** The cap is the size of the analysis payload sent to the diagnostic backend (embeddings, structural metadata, file paths) — not the size of your instruction files on disk. A typical project sends well under 1 MB. Multi-MB payloads usually mean a very large root instruction file that should be split — see [FAQ → polyglot monorepo](faq.md#i-run-a-polyglot-monorepo-should-i-have-one-claudemd-or-many).

**Diagnostic detail.** The mechanical and structural checks return full detail on both tiers, including the finding's line. The difference is the *fix* depth and *cross-file* detail: Free gets no remedies (only the fix text of the local checks), and shows which files a cross-file repetition or topic overlap touches and how many, not the lines; Pro adds the remedies, the ordered remediation workflow, and the exact line each cross-file finding names.

Free output shows the score, a card per file with its first findings, a count of the rest and a one-line tally of their kinds (`-v` lists every finding with its line), a marketing line in place of the remedies, and a separate cross-file section that counts the repetitions and topic overlaps per pair of files, without their lines:

```
  ┌─ Main (1)  6 directive / 1 constraint · 30% prose
  │ CLAUDE.md  6 dir / 1 con · 30% prose
  │   ✗       Unresolved imports: docs/setup.md  CORE:S:0024
  │   ⚠       Missing directory layout — show the project structure with a tre…  CORE:C:0035
  │     ... and 19 more
  │     6 vague · 7 brief · 1 weak
  │     ◦ 8 documentation conventions not present · -v to list
  │     ⊕ 2 Pro diagnostics — topic overlap, unbalanced topics
  │
  └─ 35 findings

  ── Cross-file ────────────────────────────────────────

  ⚠  .claude/rules/testing.md ↔ CLAUDE.md — 3 overlaps
  ⚠  .claude/rules/testing.md ↔ CLAUDE.md — 1 repetition

  Line-level detail → sign in with ails login, then upgrade to Pro

  ...
  Pro adds the remedies and the order to apply them.
  → sign in with ails login, then upgrade to Pro
```

Pro output folds a topic-overlap finding back into the per-file list with its line and its full message (`-v` shown here to avoid truncation); a cross-file *repetition* stays a summary count on both tiers — only the JSON `cross_file[]` carries its two lines. The remedies and the ordered remediation workflow go to your coding agent through the MCP `validate` tool (`-f json` carries them too); the terminal output lists findings, not fixes:

```
  ┌─ Main (1)  2 directive / 2 constraint · 33% prose
  │ CLAUDE.md  2 dir / 2 con · 33% prose
  │   ⚠       Not a git repository  CORE:G:0001
  │     L5    57% of the instructions in this file and `.claude/rules/git.md`
  │           cover the same topics, and `.claude/rules/git.md` loads alongside
  │           this file whenever work touches its paths — keep each instruction
  │           in one file so copies can't drift apart.  CORE:C:0044
  │     ◦ 8 documentation conventions not present · -v to list
  │
  └─ 26 findings
  ...
  Fix them: ails install, then ask your coding agent to run the reporails heal.
```

A finding about a single instruction inside one file — a vague, weak or too-brief instruction, say — renders with its line on both tiers; the interaction and cross-file findings are where the tiers differ, as above.

When you cross an hourly limit, the normal output is replaced at the bottom of `ails check` with the assessment-box CTA. Anonymous is pointed at signing in first (which raises the limit to 100 an hour) and then at Pro (1,200 an hour); a signed-in free user is pointed straight at upgrading to Pro; Pro is pointed at the contact form so we can see the use case and raise the cap:

```
  ⚠  Server diagnostics unavailable.
  Anonymous limit hit (5/hr). Try again in ~12 min. Sign in with `ails login` to raise it to 100/hr, then upgrade to Pro for 1,200/hr
  Did you see an error? Let us know: https://github.com/reporails/cli/issues
```

```
  ⚠  Server diagnostics unavailable.
  Hit the free limit (100/hr). Try again in ~12 min. Upgrade to Pro to raise it to 1,200/hr
  Did you see an error? Let us know: https://github.com/reporails/cli/issues
```

The same shape renders for `payload_too_large`.

The 10,000-atom cap is the same on every plan, so its message gives a route instead of an upgrade: the densest folders with their atom counts and the folders to add with `--exclude-dirs` to the command you ran, the smallest set that leaves the rest of the project under the cap. In `-f json` and the MCP reply it names the folders and the `exclude_dirs:` setting instead. Excluded folders are not checked; list them under `exclude_dirs:` in `.ails/config.yml` to keep them out on every run. Pro also gets the contact link:

```
  ⚠  Server diagnostics unavailable.
  Project too dense (11,395 atoms, 10,000 cap). The cap is the same on every plan.
  Densest folders, in atoms: .claude/skills (9,291), .claude/agents (2,033).
  Run the same command with `--exclude-dirs agents` added to get under the cap.
  Excluded folders are not checked.
  Add them to `exclude_dirs:` in `.ails/config.yml` to skip them on every run.
```

## Messages about your account

When something about your account needs your attention, `ails check` prints a short message at the end of its output:

- **A payment failed.** The message says so, and Pro stays on while the card is retried. Update the payment method from your account page.
- **Pro is ending.** The message names the date Pro ends.
- **Pro has ended.** The message says so, and the run continues on Free limits.

A warning shows on every run until it is resolved; other messages show once a day. An announcement from reporails may show as a short highlighted block, on every run. `ails check --no-promo` or `AILS_NO_PROMO=1` hides announcements; messages about your account still show. `ails check -f json` and the MCP `validate` reply carry every message as the `notices` list, and `--format github` (the GitHub Action) prints each one except announcements as a workflow annotation (see [Configuration → Output format](configuration.md#output-format)).

## How to sign in

```bash
ails login        # sign this machine in through your browser
ails logout       # sign this machine out
```

`ails login` prints a link and a short code, opens your browser when it can, and finishes when you approve. The link is valid for 30 seconds; when it runs out, run `ails login` again. You sign in once per machine, and the sign-in lasts a year. Run on a machine that is already signed in, it shows who is signed in and on which plan. The sign-in is stored in `~/.reporails/credentials.yml` (`chmod 0600` on POSIX; Windows logs a warning that NTFS ACLs are not auto-restricted, so secure the file manually if you're on Windows). `ails logout` signs out only the machine you run it on.

Your plan, Free or Pro, comes from your account, not from the machine: sign in on any machine and you get your account's plan.

For CI, create an API key on [reporails.com/account](https://reporails.com/account), add it to your CI provider's secret store, and pass it as `AILS_API_KEY` (env) or via the GitHub Action's `api-key` input — see [Configuration → Authentication](configuration.md#authentication).

## Why sign in, and why upgrade?

You can run `ails check` anonymously with no setup — the score, every local finding with its line, and per-file counts for the interaction findings are free, forever. Signing in with a free account keeps your usage under your identity, raises the hourly limit from 5 to 100 checks, and is the step before subscribing; it raises the payload cap from 2 MB to 5 MB, but does not raise the file budget, add the remedies or let `ails check --heal` write fixes. Upgrading to Pro raises the request rate and payload cap and unlocks the remedies for the findings worth fixing, plus the ordered remediation workflow your coding agent applies end to end.

---

[← Agent Support](agent-support.md) · Tiers and Limits · [Configuration →](configuration.md)
