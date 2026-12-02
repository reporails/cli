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
- Every test run now checks, in text, JSON, `github` and MCP, that each expected file is actually checked and that the service's findings reach every format, including for a named file, a folder, a file no agent loads and a file outside the project; the recorded requests are matched on the same paths the client sends them to.
- The test run never starts or stops a local service: it uses one that answers at the configured address and loudly skips the scenarios that need one when none does. Scenarios that need the bundled model skip loudly without it instead of failing.
- A test run that is cut short no longer leaves background processes holding memory for half an hour; they stop on their own after a minute idle, while the product's own idle default stays tested.
- New maintainer tooling labels each test by whether it catches deliberately planted bugs, and trims the unit and integration tests to the ones that earn their place: a test stays only as the one kept catcher of a planted bug no other test catches, as one of the tests that ran on a bug only a timeout caught, as a structural guard, or as a test of the maintainer scripts; every other test goes, and every module a removed test caught a bug in is checked again. A test run that broke or timed out names no catcher, and a test run the tool gives up on is stopped with everything it started. A test class or file left holding only helpers goes too, unless a kept test imports its helpers; a last sweep removes any helper file left with no reader.
- The planted-bug report is written and re-read by the tool that measures it, refuses to measure without the bundled model, and never counts a crashed test run as a caught bug.
- The planted-bug report now merges the outputs of separate measuring runs into one report: a module several runs measured is combined bug by bug, so a bug counts as caught on a tier when any run caught it there, every rate is recomputed from the combined bugs, a tier measured by more than one run is named with its combined rate, and `--live <ids file>` keeps only the tests the suite still collects.
- New maintainer tooling labels each test by whether it catches deliberately planted bugs, and trims the unit and integration tests to the ones that earn their place: a test stays only as the one kept catcher of a planted bug no other test catches, as one of the tests that ran on a bug only a timeout caught, as a structural guard, or as a test of the maintainer scripts; every other test goes, and every module a removed test caught a bug in is checked again. A test run that broke or timed out names no catcher, and a test run the tool gives up on is stopped with everything it started. A test class or file left holding only helpers goes too, unless a kept test imports its helpers.
- The planted-bug report is written and re-read by the tool that measures it, refuses to measure without the bundled model, and never counts a crashed test run as a caught bug.
- The unit and integration tests are cut to the ones that earn their place, module by module (131 module groups so far); every planted bug they caught before is still caught.
