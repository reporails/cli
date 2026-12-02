# Unreleased

### Added

### Changed

### Fixed

### Removed

### Internal

- A test run started from a git hook no longer writes into the repository the hook ran for; each test project keeps its own git settings.
- The `qa_fast` gate fails a new test that can pass without checking anything: an assert that only runs under a condition, loop, `try` handler or `match` case, a check over a collection never shown to be non-empty, a skip from inside the test body (however it is spelled), or a fixture prompt carrying an unrelated dead link. Existing cases are listed in a baseline that may only shrink, and the gate fails when the baseline still allows more than the suite now has.
- The test instructions (`tests/CLAUDE.md`) require a fixture to carry only its own trigger, an assertion to check the guarantee's own evidence, and a guard to be shown failing when only its own step is broken.
- The tests for checking a named file now fail when the file's own findings are missing, instead of passing on any finding for that file.
- Every test run now checks, in text, JSON, `github` and MCP, that each expected file is actually checked and that the service's findings reach every format, including for a named file, a folder, a file no agent loads and a file outside the project.
- The test run never starts or stops a local service: it uses one that answers at the configured address and loudly skips the scenarios that need one when none does. Scenarios that need the bundled model skip loudly without it instead of failing.
- A test run that is cut short no longer leaves background processes holding memory for half an hour; they stop on their own after a minute idle.
- New maintainer tooling labels each test by whether it catches deliberately planted bugs, and trims unit tests that catch nothing the rest of the suite does not already catch; a bug that only a timeout catches keeps the tests that ran on it, and a test run it gives up on is stopped with everything it started. It judges each test by the code the test itself runs, never removes a test that was not run against a planted bug, and re-checks every module a removed test caught a bug in. A test class or file left holding only helpers goes too.
- A test run that is cut short no longer leaves background processes holding memory for half an hour; they stop on their own after a minute idle, while the product's own idle default stays tested.
- New maintainer tooling labels each test by whether it catches deliberately planted bugs, and trims unit tests that catch nothing the rest of the suite does not already catch; a bug that only a timeout catches keeps the tests that ran on it, and a test run it gives up on is stopped with everything it started. It judges each test by the code the test itself runs, never removes a test that was not run against a planted bug, and re-checks every module a removed test caught a bug in.
- The planted-bug report is written and re-read by the tool that measures it, refuses to measure without the bundled model, and never counts a crashed test run as a caught bug.