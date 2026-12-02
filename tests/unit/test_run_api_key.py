"""One check sends the sign-in its run memoized, in its handshake and in its lint request alike."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import patch

import pytest

from reporails_cli.core.platform.adapters.key_check import handshake
from reporails_cli.core.platform.adapters.server_lint import ServerLint
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.run import PathAnchors
from reporails_cli.core.platform.dto.sign_in import Credential
from reporails_cli.interfaces.mcp import server
from tests.fake_models import no_models
from tests.unit.test_key_check import _FakeGet, _handshake_reply
from tests.unit.test_notices_carry import _map


def _sign_in(home: Path, key: str) -> None:
    credentials = home / ".reporails" / "credentials.yml"
    credentials.parent.mkdir(parents=True, exist_ok=True)
    credentials.write_text(f"api_key: {key}\nsite: https://reporails.com\n", encoding="utf-8")


@pytest.mark.unit
@pytest.mark.subsys_api
@pytest.mark.usefixtures("server_reachable")
def test_handshake_and_lint_request_send_the_key_the_run_memoized(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A sign-in finishing between the handshake and the lint request changes neither request's key."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    for name in ("AILS_API_KEY", "AILS_SERVER_URL", "AILS_DEV_MODE"):
        monkeypatch.delenv(name, raising=False)
    run = RunContext()
    assert run.has_api_key() is False
    get = _FakeGet(_handshake_reply(200, {"verdict": "ok"}))
    handshake("cli", tier=run.tier(), credential=run.credential(), fetch=get)

    _sign_in(tmp_path, "rr_signed_in_mid_check")
    with (
        patch(
            "reporails_cli.core.platform.adapters.api_client.project_payload",
            return_value={"files": [{"path": "CLAUDE.md"}], "atoms": []},
        ),
        patch("httpx.post") as post,
    ):
        ServerLint(run.tier(), run.credential()).lint(
            _map(), (), 0, anchors=PathAnchors(tmp_path, (tmp_path / "nowhere",))
        )

    assert "Authorization" not in get.seen["headers"]
    assert "Authorization" not in post.call_args.kwargs["headers"]
    assert run.has_api_key() is False


@pytest.mark.unit
@pytest.mark.subsys_server
def test_one_validate_call_answers_signed_in_from_the_credential_its_run_memoized(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A sign-in changing mid-call neither splits the call's two reads nor reaches the credential twice."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.delenv("AILS_SERVER_URL", raising=False)
    root = tmp_path / "project"
    root.mkdir()
    (root / "CLAUDE.md").write_text(
        "# Project\n\nRun tests before committing.\n\nNever push to main.  \n", encoding="utf-8"
    )
    reads: list[str] = []

    def credential() -> Credential | None:
        reads.append("read")
        return Credential("rr_first_read", "https://reporails.com", "sign-in") if len(reads) == 1 else None

    monkeypatch.setattr("reporails_cli.core.platform.config.run_context.resolve_credential", credential)
    monkeypatch.setattr("reporails_cli.core.platform.config.api_key.resolve_credential", credential)
    monkeypatch.setattr(
        server,
        "run_pipeline_for_path",
        lambda *_a, **_k: ({"files": {"CLAUDE.md": {"findings": []}}, "tier": "free"}, None, 5.0),
    )
    server.validate_states.clear()

    asyncio.run(server._validate_reply(str(root), False, None, root, no_models(), run=RunContext()))

    state = next(iter(server.validate_states.values()))
    assert reads == ["read"]
    assert state.unpaid_reply is True
