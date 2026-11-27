"""One `ails` command builds exactly one `RunContext` and passes it down."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.cli.main import app

pytestmark = [pytest.mark.unit, pytest.mark.subsys_classify]


def test_rules_list_builds_one_run(monkeypatch: pytest.MonkeyPatch) -> None:
    builds: list[int] = []
    original = RunContext.__init__

    def counting(self: RunContext, *args: object, **kwargs: object) -> None:
        builds.append(1)
        original(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(RunContext, "__init__", counting)
    result = CliRunner().invoke(app, ["rules", "list", "-c", "skills", "-f", "json"])
    assert result.exit_code == 0, result.output
    assert len(builds) == 1
