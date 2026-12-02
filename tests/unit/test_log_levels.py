"""Logger levels held for a block come back; the logging setup and run timing behave in a long-lived process."""

import logging
import time
from collections.abc import Iterator

import pytest

from reporails_cli.core.platform.observability import stage_timer
from reporails_cli.core.platform.observability.stage_timer import StageTimer


@pytest.fixture
def package_logger(monkeypatch: pytest.MonkeyPatch) -> Iterator[logging.Logger]:
    """The `reporails_cli` logger with no handler of its own, restored afterwards."""
    log = logging.getLogger("reporails_cli")
    timer = logging.getLogger(stage_timer.__name__)
    saved = (list(log.handlers), log.level, log.propagate, timer.level)
    log.handlers = []
    yield log
    log.handlers, log.level, log.propagate, timer.level = saved


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_run_measures_marks_from_its_own_start_and_drops_the_previous_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AILS_STAGE_TIMING", "1")
    timer = StageTimer()
    timer.reset(enabled=True)
    time.sleep(0.2)
    with timer.run("first", enabled=True):
        timer.mark("load")
    load = next(r for r in timer.records if r.stage == "load")
    assert load.ms < 100
    with timer.run("second", enabled=True):
        pass
    assert [r.stage for r in timer.records] == ["second"]
