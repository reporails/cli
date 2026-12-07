"""A run the server refused is not an offline run: banner names the tier, Quality says why."""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FindingItem, FunnelError
from reporails_cli.core.platform.dto.platform import CombinedResult, ServerReply
from reporails_cli.formatters.text import display


def _render(err: FunnelError | None, tmp_path, capsys) -> str:
    finding = FindingItem(file=str(tmp_path / "CLAUDE.md"), line=2, severity="warning", rule="CORE:S:0001", message="m")
    result = CombinedResult(findings=(finding,), quality=None, reply=ServerReply(server_error=err))
    display.print_text_result(
        RunContext(),
        result,
        elapsed_ms=0,
        ascii_mode=True,
        verbose=False,
        project_root=tmp_path,
        extras=display.TextExtras(funnel_error=err),
    )
    return capsys.readouterr().out


@pytest.mark.subsys_diagnostic
@pytest.mark.subsys_funnel
@pytest.mark.unit
@pytest.mark.subsys_cli_ux
@pytest.mark.module(
    "src/reporails_cli/formatters/text/display.py",
    "src/reporails_cli/formatters/text/funnel_cta.py",
)
def test_paid_tier_refusal_shows_pro_banner(tmp_path, capsys) -> None:
    err = FunnelError(error="payload_too_large", tier="pro", limit=100, size=200, status=413)
    assert "Diagnostics — Pro" in _render(err, tmp_path, capsys)
