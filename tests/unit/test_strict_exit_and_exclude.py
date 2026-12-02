"""Regression tests for two 0.5.12 fixes lacking a natural home: strict-exit
path-form alignment and the `exclude_files` re-filter on the `@import` link-walk.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from reporails_cli.core.platform.dto.run import PathAnchors


@dataclass
class _Finding:
    file: str


@dataclass
class _Result:
    findings: tuple[_Finding, ...]


class TestStrictExitOnRejectedKey:
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_strict_exits_on_rejected_key_with_no_local_findings(self, tmp_path: Path) -> None:
        """Regression: a revoked or unknown `AILS_API_KEY` returned exit 0 under `--strict`
        whenever the tree itself carried no local findings, because `_should_exit_strict`
        only ever looked at `result.findings`. An auth rejection must fail `--strict` on
        its own, independent of whether the target has anything else wrong with it."""
        from reporails_cli.core.platform.dto.diagnostics import FunnelError
        from reporails_cli.interfaces.cli.check_orchestration import _should_exit_strict

        result = _Result(findings=())
        rejected = FunnelError(error="invalid_api_key", status=401)

        assert _should_exit_strict(True, set(), PathAnchors(tmp_path, (Path.home(),)), result, rejected) is True

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_plain_run_stays_zero_on_rejected_key(self, tmp_path: Path) -> None:
        """A plain (non-strict) run never turns the auth rejection into a new exit
        code — it stays 0 and the message alone carries the news."""
        from reporails_cli.core.platform.dto.diagnostics import FunnelError
        from reporails_cli.interfaces.cli.check_orchestration import _should_exit_strict

        result = _Result(findings=())
        rejected = FunnelError(error="invalid_api_key", status=401)

        assert _should_exit_strict(False, set(), PathAnchors(tmp_path, (Path.home(),)), result, rejected) is False

    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_strict_unaffected_by_an_unrelated_funnel_error(self, tmp_path: Path) -> None:
        """A non-auth funnel error (e.g. a rate limit) must not itself trip `--strict` —
        only the two auth-rejection tokens do."""
        from reporails_cli.core.platform.dto.diagnostics import FunnelError
        from reporails_cli.interfaces.cli.check_orchestration import _should_exit_strict

        result = _Result(findings=())
        rate_limited = FunnelError(error="rate_limit_exceeded", status=429)

        assert _should_exit_strict(True, set(), PathAnchors(tmp_path, (Path.home(),)), result, rate_limited) is False
