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


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_test_fetches_the_model_before_running_the_rules(monkeypatch) -> None:
    """`ails test` obtains the model through the same fetch step `ails check` uses,
    before any rule is run."""
    from reporails_cli.core.lint import harness
    from reporails_cli.interfaces.cli import check_support as bundled_mod

    calls: list[str] = []
    monkeypatch.setattr(bundled_mod, "ensure_models_available", lambda _fetch, _run: calls.append("fetch") or object())
    monkeypatch.setattr(harness, "run_harness", lambda *a, **k: calls.append("run") or [])

    runner.invoke(app, ["test", "--rule", "CORE:S:0002"])

    assert calls == ["fetch", "run"]


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_score_is_not_an_option_of_test() -> None:
    """`ails test --score` is rejected as an unknown option."""
    result = runner.invoke(app, ["test", "--score"])

    assert result.exit_code == 2
    assert "No such option" in result.output
