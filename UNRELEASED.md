# Unreleased

### Added

### Changed

### Fixed

### Removed

### Internal

- A test run started from a git hook no longer writes into the repository the hook ran for; each test project keeps its own git settings.
- The `qa_fast` gate fails a new test that can pass without checking anything: an assert that only runs under a condition, loop, `try` handler or `match` case, a check over a collection never shown to be non-empty, a skip from inside the test body (however it is spelled), or a fixture prompt carrying an unrelated dead link. Existing cases are listed in a baseline that may only shrink.
- The test instructions (`tests/CLAUDE.md`) require a fixture to carry only its own trigger, an assertion to check the guarantee's own evidence, and a guard to be shown failing when only its own step is broken.
- The tests for checking a named file now fail when the file's own findings are missing, instead of passing on any finding for that file.
- Every test run now checks, in text, JSON, `github` and MCP, that each expected file is actually checked and that the service's findings reach every format, including for a named file, a folder, a file no agent loads and a file outside the project.
- The test run no longer stops a local service it did not start, and does not retry a local service start that already failed.
- A test run that is cut short no longer leaves background processes holding memory for half an hour; they stop on their own after a minute idle.
- New maintainer tooling labels each test by whether it catches deliberately planted bugs, and trims unit tests that catch nothing the rest of the suite does not already catch; a bug that only a timeout catches keeps the tests that ran on it, and a test run it gives up on is stopped with everything it started.
- Unit tests are trimmed to those that alone catch a deliberately planted bug, module by module (42 modules); every bug the trimmed tests caught is still caught. A committed report labels every remaining test and gives the planted-bug catch rate for each module behind the README's promises.
