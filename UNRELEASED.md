# Unreleased

### Added

### Changed

### Fixed

### Removed

### Internal

- A test run started from a git hook no longer writes into the repository the hook ran for; each test project keeps its own git settings.
- The pre-commit test gate fails a new test that asserts inside a condition, loop, `try` handler or `match` case, asserts over a collection (a name, attribute, subscript or call) it never checked was non-empty, skips from inside its body (however `skip` was imported), or carries a dead link in a fixture prompt, including one built from other constants; existing cases are listed in a baseline that may only shrink, and is rewritten smaller as they are fixed.
- The test instructions (`tests/CLAUDE.md`) require a fixture to carry only its own trigger, an assertion to check the guarantee's own evidence, and a guard to be shown failing when only its stage is broken.
- The mutation probe plants stage-skip mutants (a deleted call, an early return, a forced branch) beside operator swaps, and its JSON report gives planted, killed and survived counts per class.
- The tests for checking a named file now assert the file's own content finding instead of its presence in the JSON `files` map, with fixture prompts that carry only that one trigger, so a run that skips a named file's content checks fails them.
- The per-run property tests now watch the server leg: a recording stand-in (in front of the local dev api when it runs, started by the suite if needed, and stopped on the next run when a killed run left it behind) checks that every expected file reaches the content checks, that one diagnose request carries exactly those files, and that the server's findings appear in text, JSON, `github` and MCP, including for a named file, a folder, a file no agent loads and a file outside the project.
- `poe proof` labels every test proven or unproven by which planted bugs it catches (confirmed on re-run), per unit, integration and behave tier, starting with the modules behind each user-facing guarantee; the mutation probe and the proof share one restore and one kill-confirmation helper, and a test already run green or red on the same unchanged code is not re-run for the next module; a recorded set of planted bugs can be replayed exactly against a reduced test set.
- `poe proof` labels every test proven or unproven by which planted bugs it catches (confirmed on re-run), per unit, integration and behave tier, starting with the modules behind each user-facing guarantee; the mutation probe and the proof share one restore and one kill-confirmation helper, and a test already run green or red on the same unchanged code is not re-run for the next module; `scripts/reset_plan.py` keeps only the unit tests that alone catch a planted bug, removes the rest, and fails when a bug caught before goes uncaught after.
