# Tests

Tests for the `reporails` CLI: `tests/unit/` (pytest, pure logic), `tests/integration/` (pytest, real components and I/O), `tests/behave/` (scenarios driving the real `ails` binary and MCP server).

## Placement

- Put a composed or user-facing guarantee in `tests/behave/` or `tests/integration/`.
- Put pure logic the upper tiers cannot reach in `tests/unit/`, naming why in the test.
- Read a module's existing tests fully before adding one; extend instead of duplicating.
- Tag every test and scenario with one lane, its subsystems and the source files it checks; `scripts/test_tags.py` reads the tags, `uv run poe test_markers` enforces them, `scripts/test_select.py` selects by them.
- *Never modify golden fixtures in `tests/fixtures/golden/`; update the expected output file beside them.*

## Proof

Count a test as earned only after it went red on a planted bug in the code it guards. In 0.6.9, `ails check <file no agent loads>` ran zero content checks while its guard stayed green: the fixture carried a dead link, and the link finding alone put the file in the `files` map the scenario asserted.

1. **Clean fixture**: give a fixture only the triggers its assertion is about; a dead link or a hedge word is a contaminant.
2. **Own evidence**: assert the guarantee's own evidence and name the producer of each value — a content-rule finding on the file, `stats.m_probe_count`, or the file in the stand-in server's recorded diagnose request.
3. **Partial red-proof**: break only the guarded stage (skip the content stage for one file), keep every other producer live, watch the guard go red, then restore.
4. **No vacuous pass**: assert a collection non-empty before `all()` or a loop over it, and declare a missing prerequisite with `@pytest.mark.skipif(..., reason=...)`.

*Never assert inside an `if`, never call `pytest.skip` inside a test body, and never assert a proxy another producer satisfies, such as presence in the `files` map.* `scripts/check_test_quality.py` in `uv run poe qa_fast` fails an assert inside an `if` (`if-guarded-assert`) and a `pytest.skip` in a test body (`bare-skip`); its baseline only shrinks. No check catches a proxy assertion: the reviewer names the producer behind each asserted value.

## Running

- Run `uv run poe qa_fast` before every commit and `uv run poe qa` before a release.
- Run `uv run behave tests/behave`; it resolves `ails` from `PATH`, so another venv's `bin` first tests that tree.
- Keep every `git` call inside the test's own project; `tests/suite_env.py` drops `GIT_DIR` and its siblings.
