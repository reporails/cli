"""Logger levels held for a block come back; the logging setup and run timing behave in a long-lived process."""

import logging
from collections.abc import Iterator

import pytest

from reporails_cli.core.platform.observability import stage_timer


@pytest.fixture
def package_logger(monkeypatch: pytest.MonkeyPatch) -> Iterator[logging.Logger]:
    """The `reporails_cli` logger with no handler of its own, restored afterwards."""
    log = logging.getLogger("reporails_cli")
    timer = logging.getLogger(stage_timer.__name__)
    saved = (list(log.handlers), log.level, log.propagate, timer.level)
    log.handlers = []
    yield log
    log.handlers, log.level, log.propagate, timer.level = saved
