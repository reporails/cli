# Unreleased

### Added

### Changed

- Server diagnostics now require reporails 0.6.10 or newer. An older version gets a message asking you to run `ails update`, and its local checks still report.

### Fixed

- A named file no agent loads now gets the content findings an instruction file gets on its own, whether it is named alone or in a folder, on `ails check` and on the MCP `validate` tool; findings that depend on other files, such as broken links, stay off it. A project's own rule packages that apply to every agent also report on it.
- The notice on a named file no agent loads says "checked" only when that file's content checks ran, and otherwise says its content checks did not run.
- The notice on a named file no agent loads now says it was scored only when the run received a score, and otherwise says the file was checked without a score.
- With `ails check <file> --heal`, the missing-section suggestions for a named file no agent loads name that file, instead of another project file or "no main instruction file".
- In the x-ray graph, file cards no longer cover the tool lanes or their labels, whatever number of tool kinds are tracked, and the graph shrinks to fit its column and scrolls sideways inside it only when there are too many tool kinds to fit.
- In the x-ray graph, the labels of repeated failures stay clear of the cards.
- In the x-ray right column, the own-context row shows its whole name, with how its size was measured on the line below it.
- In the x-ray details, text wraps between words instead of breaking inside one.
- In the x-ray header, a long agent name ends with an ellipsis instead of being cut off.
- In the x-ray details, the close button stays visible on narrower windows.
- In the x-ray graph, station dots stay easy to click when the graph is zoomed out to fit.
- In the x-ray graph, a no-activity or failure label with no room shows a short form or nothing, and its full text on hover, instead of covering a card.

### Removed

### Internal

- `qa_fast` runs only the tests that check the files a change touches, and says so when a changed file has no test naming it and every suite runs instead. `poe test_markers` fails a test or scenario that names no source file or area, a name that points at a missing file or one outside the source folders, a lane set on a single parametrized case, and any source file, script or git hook that no test names unless it is on a baseline that may only shrink; a test file git ignores names nothing, so a fresh checkout gets the same verdict.
- A test run started from a git hook no longer writes into the repository the hook ran for; each test project keeps its own git settings.
- The end-to-end scenarios never contact the hosted diagnostics service: like the unit tests, they ignore every `AILS_*` setting in the developer's environment.
- The `qa_fast` gate runs only the tests a change reaches (`poe test_changed`), always runs the architecture tests for a source change, and says when a change it cannot map falls back to whole suites (unit, integration, smoke or every end-to-end feature); the full suite still runs at the release gate. End-to-end scenarios can be picked by feature and line; the first line of a scenario outline picks every example of it.
- The `qa_fast` gate fails a new test that can pass without checking anything: an assert that only runs under a condition, loop, `try` handler or `match` case, a check over a collection never shown to be non-empty, a skip from inside the test body (however it is spelled), or a fixture prompt carrying an unrelated dead link. Existing cases are listed in a baseline that may only shrink, and the gate fails when the baseline still allows more than the suite now has.
- The test instructions (`tests/CLAUDE.md`) require a fixture to carry only its own trigger, an assertion to check the guarantee's own evidence, and a guard to be shown failing when only its own step is broken. The `qa_fast` gate fails a test that asserts under a condition or skips from inside its body, and a fixture carrying an unrelated dead link; whether an assertion checks the guarantee's own evidence, and whether a guard fails on its own step alone, rest on review.
- The tests for checking a named file now fail when the file's own findings are missing, instead of passing on any finding for that file.
- Every test run now checks, in text, JSON, `github` and MCP, that each expected file is actually checked and that the service's findings reach every format, including for a named file, a folder, a file no agent loads and a file outside the project; the recorded requests are matched on the same paths the client sends them to.
- The test run never starts or stops a local service: it uses one that answers at the configured address and loudly skips the scenarios that need one when none does. Scenarios that need the bundled model skip loudly without it instead of failing.
- A test run that is cut short no longer leaves background processes holding memory for half an hour; they stop on their own after a minute idle, while the product's own idle default stays tested.
- New maintainer tooling labels each test by whether it catches deliberately planted bugs, and trims the unit and integration tests to the ones that earn their place: a test stays only as the one kept catcher of a planted bug no other test catches, as one of the tests that ran on a bug only a timeout caught, as a structural guard, or as a test of the maintainer scripts; every other test goes, and every module a removed test caught a bug in is checked again. A test run that broke or timed out names no catcher, and a test run the tool gives up on is stopped with everything it started. A test class or file left holding only helpers goes too, unless a kept test imports its helpers; a last sweep removes any helper file left with no reader.
- The planted-bug report is written and re-read by the tool that measures it, refuses to measure without the bundled model, and never counts a crashed test run as a caught bug.
- The planted-bug report now merges the outputs of separate measuring runs into one report: a module several runs measured is combined bug by bug, so a bug counts as caught on a tier when any run caught it there, every rate is recomputed from the combined bugs, a tier measured by more than one run is named with its combined rate, and `--live <ids file>` keeps only the tests the suite still collects.
- The repository's planted-bug report is rebuilt after the second cut and the restored git-hook check: every test the suite still collects and every end-to-end scenario carries a proven or unproven label, every guarantee module is measured on every tier (the end-to-end scenarios included), and no test counts as proven without a recorded caught bug.
- A release is checked locally against the same checks CI runs, and is refused when its version has no section in `CHANGELOG.md`. The checks that need the bundled model refuse to run without it instead of passing, and the full check fits one machine's memory. After a failed check, the next run first re-runs the tests that failed or were never reached.
- The test-trimming tool shows, per re-checked module, how many planted bugs each test tier caught before and after the trim, each tier counted over the planted bugs it ran before (its tests go red on a wrong sample count or a wrong any-tier count), and lists every kept test with why it stays and the planted bugs it is recorded catching.
- The kept-test list also shows, for each planted bug a kept test is the catcher of, what the end-to-end scenarios did on it and on which tree: caught, survived, not reached, or not yet run; a report's tree is named once for both tools, by any spelling of the report's path.
- The proof report shows the unit tier's kill rate over the same planted bugs the behave tier ran, beside the behave rate.
- The proof report keeps an end-to-end scenario's planted-bug record when the scenario moves within its feature file since the bugs were planted, labels every scenario no run reached as unproven, drops a record whose scenario is gone with a note, and refuses a record it cannot place.
- The scenario coverage map now records the lines the x-ray page server runs: a test scenario stops its x-ray page server gracefully, and forces it only if it is still running after ten seconds (a stopped server that is not yet reaped counts as gone).
- The unit and integration tests are cut to the ones that earn their place, module by module (213 module groups, then a second cut across 17 modules once the end-to-end scenarios caught their planted bugs), and helper files no remaining test reads are removed; every planted bug they caught before is still caught. A unit test also goes once the end-to-end scenarios catch the planted bugs it was kept for. The test-quality allowance shrinks with them, so the weak test shapes that left with the cut cannot return.
- The repository keeps the cut's record: per re-checked module, the planted bugs each test tier caught before and after the cut (none lost on any module), and every kept test with why it stays, including the planted bug the end-to-end scenarios miss that each kept unit or integration test is the catcher of.
- The test suite again checks that a test run started from a git hook leaves the repository's own git settings alone, and the test-trimming tool always keeps that check.
- Each architecture check's description now states everything it rejects and every case it is known to miss, and a code comment no longer names a function that is gone.
- The x-ray page's end-to-end scenarios now fill both file-card columns, track up to eight tool kinds, and check at 1280 and 1920 px that no text is cut without an ellipsis, no word splits mid-word and no card covers another card, a track or a label, in every kind of details the page opens; each new check fails on the layout it guards, including a no-activity label over a card.
