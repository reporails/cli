"""Tests for interfaces/cli/check_notices.py — the --heal user-facing notices."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import FunnelError
from reporails_cli.interfaces.cli.check_notices import _emit_heal_withheld


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_heal_auth_required_says_fixes_need_a_pro_account(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The --heal notice says fixes need a Pro account and points to `ails login`."""
    monkeypatch.setattr(RunContext, "has_api_key", lambda _self: False)
    _emit_heal_withheld(RunContext(), "text", funnel_error=None, tier=None, server_replied=False)
    output = capsys.readouterr().out
    assert "pro account" in output.lower()
    assert "ails login" in output.lower()
    assert "enable" not in output.lower()


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_heal_notice_for_a_signed_in_run_without_a_server_reply_does_not_say_pro(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(RunContext, "has_api_key", lambda _self: True)
    _emit_heal_withheld(RunContext(), "text", funnel_error=None, tier="free", server_replied=False)
    assert "pro account" not in capsys.readouterr().out.lower()


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_heal_notice_for_a_rejected_key_points_at_sign_in(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(RunContext, "has_api_key", lambda _self: True)
    _emit_heal_withheld(
        RunContext(),
        "text",
        funnel_error=FunnelError(error="invalid_api_key", status=401),
        tier=None,
        server_replied=False,
    )
    assert "ails login" in capsys.readouterr().out.lower()


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_heal_notice_under_json_goes_to_stderr_with_its_code(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(RunContext, "has_api_key", lambda _self: True)
    _emit_heal_withheld(RunContext(), "json", funnel_error=None, tier="free", server_replied=True)
    captured = capsys.readouterr()
    assert captured.out == "" and '"heal_requires_pro"' in captured.err


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_github_server_refusal_escapes_percent_and_crlf(capsys) -> None:
    from reporails_cli.core.platform.dto.pipeline import Refusal
    from reporails_cli.interfaces.cli.check_notices import _emit_server_refusal

    _emit_server_refusal("github", Refusal("kind", "100%\r\nnext"))
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[0] == "::error::100%25%0D%0Anext"
    assert json.loads(lines[-1]) == {"error": "kind", "message": "100%\r\nnext"}


@pytest.mark.unit
@pytest.mark.subsys_cli_ux
def test_github_credential_refusal_last_line_reads_as_credential_not_sent(capsys, monkeypatch) -> None:
    from reporails_cli.core.platform.dto.pipeline import Refusal
    from reporails_cli.interfaces.cli.check_notices import _emit_server_refusal

    message = "Your key was not sent to http://192.0.2.1:9. Use reporails' own server or unset the key."
    _emit_server_refusal("github", Refusal("credential_not_sent", message))
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[0].startswith("::error::") and "http://192.0.2.1:9" in lines[0]

    path = Path(__file__).resolve().parents[2] / "action" / "parse_result.py"
    spec = importlib.util.spec_from_file_location("parse_result_gh", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr("sys.stdin", io.StringIO(lines[-1]))
    module.main()
    out = dict(line.split("=", 1) for line in capsys.readouterr().out.strip().splitlines())
    assert out["_RESULT"] == "credential-not-sent"
    assert out["_SERVER_REASON"] == "credential_not_sent"
