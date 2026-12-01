# Unreleased

### Added

### Changed

### Fixed

### Removed

### Internal

- A test run started from a git hook no longer writes into the repository the hook ran for; each test project keeps its own git settings.
- The pre-commit test gate fails a new test that asserts inside a condition, asserts over a collection it never checked was non-empty, skips from inside its body, or carries a dead link in a fixture prompt; existing cases are listed in a baseline that may only shrink, and is rewritten smaller as they are fixed.
- The test instructions (`tests/CLAUDE.md`) require a fixture to carry only its own trigger, an assertion to check the guarantee's own evidence, and a guard to be shown failing when only its stage is broken.
- The mutation probe plants stage-skip mutants (a deleted call, an early return, a forced branch) beside operator swaps, and its JSON report gives planted, killed and survived counts per class.
- The tests for checking a named file now assert the file's own content finding instead of its presence in the JSON `files` map, with fixture prompts that carry only that one trigger, so a run that skips a named file's content checks fails them.
