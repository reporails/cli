"""Regression test for `interfaces/cli/test_command.py`.

Covers the bare `ails test` invocation (no `--rules-root`), which used to resolve
`--rules-root`'s `"."` default relative to the invoking cwd — almost never a rules
directory with an agent `config.yml` — so it always printed "No rules found." /
"Agent config not found" and exited 1, regardless of the rule corpus's real state.
"""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from reporails_cli.core.platform.config.config import get_rules_path
from reporails_cli.interfaces.cli.main import app

runner = CliRunner()


@pytest.mark.unit
@pytest.mark.requires_model
@pytest.mark.subsys_cli_ux
def test_bare_test_resolves_the_bundled_rules() -> None:
    """A bare `ails test` (no `--rules-root`) must resolve the bundled framework
    rules — same resolution `get_rules_path()` gives every other command — instead
    of failing to find any rules from the invoking cwd."""
    result = runner.invoke(app, ["test", "--rule", "CORE:S:0002"])

    assert "No rules found." not in result.output
    assert "Agent config not found" not in result.output
    assert "Discovered 1 rule(s)" in result.output
    # Rule fixtures are kept out of the repository, so a clean checkout has none to run.
    fixtures = get_rules_path() / "core" / "section-headers-present" / "tests"
    if fixtures.is_dir():
        assert "Passed:          1" in result.output
    else:
        assert "No fixtures:     1" in result.output
