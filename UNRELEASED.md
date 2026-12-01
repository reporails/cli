# Unreleased

### Added

### Changed

### Fixed

### Removed

### Internal

- A test run started from a git hook no longer writes into the repository the hook ran for; each test project keeps its own git settings.
- The pre-commit test gate fails a new test that asserts inside a condition, asserts over a collection it never checked was non-empty, skips from inside its body, or carries a dead link in a fixture prompt; existing cases are listed in a baseline that may only shrink.
