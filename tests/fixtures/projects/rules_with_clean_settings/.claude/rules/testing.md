# Testing

Run `pytest -x` before every commit in the `tests/` folder.
Never mock the database in integration tests; use the `testcontainers` fixture.
