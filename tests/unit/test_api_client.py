"""Tests for core/api_client.py — diagnostic API client."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config import api_key as api_key_mod
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.errors import (
    CredentialsUnreadableError,
)
from reporails_cli.core.platform.dto.diagnostics import LintResponse
from reporails_cli.core.platform.dto.ruleset import RulesetMap, RulesetSummary
from reporails_cli.core.platform.dto.run import PathAnchors
from tests.conftest import ails_client

pytestmark = pytest.mark.usefixtures("server_reachable")

_ROOT = Path("/tmp/reporails-test-scan-root")
_ANCHORS = PathAnchors(_ROOT, (Path("/nonexistent-home"),))


def _make_map() -> RulesetMap:
    return RulesetMap(
        schema_version="1.0.0",
        embedding_model="test",
        generated_at="2026-01-01T00:00:00Z",
        files=(),
        atoms=(),
        summary=RulesetSummary(n_atoms=0, n_charged=0, n_neutral=0),
    )


class TestFaultDistinction:
    """A caught fault becomes a distinct typed cause; genuine absence stays "".

    Models `test_auth_error_messaging.py`: monkeypatch the file/config reads so each
    fault class is exercised without a real corrupt file on the host.
    """

    @pytest.mark.unit
    @pytest.mark.subsys_api
    def test_client_degrades_to_anonymous_on_corrupt_credentials(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A fault reading the credentials → no raise, no key for the diagnostics server, visible WARNING."""
        import logging

        def _raise_creds() -> None:
            raise CredentialsUnreadableError("corrupt")

        monkeypatch.setattr(api_key_mod, "stored_credential", _raise_creds)

        with caplog.at_level(logging.WARNING, logger="reporails_cli.core.platform.config.api_key"):
            credential = RunContext().credential()

        assert credential is None
        assert any(rec.levelno == logging.WARNING for rec in caplog.records)


class TestScanRootThreading:
    """The wire scan root is the checked project's own root, never the terminal's cwd."""

    @pytest.mark.unit
    @pytest.mark.subsys_api
    def test_lint_threads_the_given_root_into_local_findings(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: object
    ) -> None:
        """`lint(local=..., root=...)` must pass the same root to `project_local`."""
        from unittest.mock import patch

        from reporails_cli.core.platform.dto.models import LocalEntry

        project_root = tmp_path / "project"  # type: ignore[operator]
        project_root.mkdir()
        elsewhere = tmp_path / "elsewhere"  # type: ignore[operator]
        elsewhere.mkdir()
        monkeypatch.chdir(elsewhere)

        captured: list[object] = []

        def _fake_project_local(local: object, mapped: object, anchors: PathAnchors) -> dict:
            captured.append(anchors.root)
            return {"local": []}

        local = (LocalEntry(rule="r", file=str(project_root / "CLAUDE.md"), line=1, severity="warning", check=""),)

        with (
            patch(
                "reporails_cli.core.platform.adapters.api_client.project_payload",
                return_value=_payload_with_file(),
            ),
            patch(
                "reporails_cli.core.platform.adapters.api_client.project_local",
                side_effect=_fake_project_local,
            ),
            patch("httpx.post") as mock_post,
        ):
            client = ails_client("https://example.test", tier="pro")
            client.lint(_make_map(), local, anchors=PathAnchors(project_root, (Path("/nonexistent-home"),)))

        assert captured == [project_root]
        assert mock_post.call_count == 1


def _payload_with_file() -> dict:
    return {
        "schema_version": "1.0.0",
        "embedding_model": "test",
        "generated_at": "2026-01-01T00:00:00Z",
        "files": [{"path": "CLAUDE.md"}],
        "atoms": [],
        "summary": {"n_atoms": 0, "n_charged": 0, "n_neutral": 0},
    }


def _ok_reply(body: dict) -> object:
    """A fake 200 `httpx` reply carrying `body`."""

    class _Ok:
        status_code = 200
        text = ""

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return body

    return _Ok()


def _lint_through(post, api_key: str = "") -> tuple[LintResponse, int]:  # type: ignore[no-untyped-def]
    """Run one lint with `httpx.post` replaced by `post`; return the response and the number of posts made."""
    from unittest.mock import MagicMock, patch

    mock_post = MagicMock(side_effect=post)
    with (
        patch("reporails_cli.core.platform.adapters.api_client.project_payload", return_value=_payload_with_file()),
        patch("httpx.post", mock_post),
    ):
        client = ails_client("https://example.test", api_key=api_key or None, tier="free")
        client.api_key = api_key
        response = client.lint(_make_map(), anchors=_ANCHORS)
    return response, mock_post.call_count


class TestBodyWithoutReportIsRefused:
    @staticmethod
    def _post_200(body: dict) -> LintResponse:
        return _lint_through(lambda *args, **kwargs: _ok_reply(body))[0]


class TestRateLimitCooldown:
    """A 429 is remembered locally: runs inside its window replay the rate-limit
    error without a round-trip, and the call resumes once the window ends."""

    _BODY_429 = (
        '{"error": "rate_limit_exceeded", "tier": "anonymous", "limit": 5, '
        '"reset_in": 1200, "upgrade_url": "https://reporails.com/account"}'
    )

    def _fake_post(self, status: int, text: str):  # type: ignore[no-untyped-def]
        import httpx

        class _FakeResponse:
            status_code = status

            def __init__(self) -> None:
                self.text = text

            def raise_for_status(self) -> None:
                raise httpx.HTTPStatusError(str(status), request=None, response=self)

        return lambda *args, **kwargs: _FakeResponse()

    _lint = staticmethod(_lint_through)

    @pytest.mark.unit
    @pytest.mark.subsys_api
    def test_429_is_replayed_locally_without_a_request(self) -> None:
        first, calls = self._lint(self._fake_post(429, self._BODY_429))
        assert calls == 1
        assert first.funnel_error is not None and first.funnel_error.error == "rate_limit_exceeded"

        second, calls = self._lint(self._fake_post(200, "{}"))
        assert calls == 0
        err = second.funnel_error
        assert err is not None
        assert err.error == "rate_limit_exceeded"
        assert (err.tier, err.limit, err.status) == ("anonymous", 5, 429)
        assert err.upgrade_url == "https://reporails.com/account"
        assert 0 < err.reset_in <= 1200


@pytest.mark.unit
@pytest.mark.subsys_api
def test_a_lint_to_a_server_the_key_may_not_reach_sends_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """The lint answers `credential_not_sent` naming the server, and no request is made."""
    from unittest.mock import patch

    monkeypatch.delenv("AILS_DEV_MODE", raising=False)
    monkeypatch.setenv("AILS_API_KEY", "rr_stored")
    client = ails_client("https://staging.example.com", credential=RunContext().credential())
    with (
        patch("reporails_cli.core.platform.adapters.api_client.project_payload", return_value=_payload_with_file()),
        patch("httpx.post") as post,
    ):
        response = client.lint(_make_map(), anchors=_ANCHORS)
    assert response.funnel_error is not None and response.funnel_error.error == "credential_not_sent"
    assert "https://staging.example.com" in response.funnel_error.message
    post.assert_not_called()
