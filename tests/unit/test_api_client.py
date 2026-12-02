"""Tests for core/api_client.py — diagnostic API client."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.api_key import stored_credential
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
    def test_corrupt_credentials_raises_typed_cause(self, monkeypatch: pytest.MonkeyPatch, tmp_path: object) -> None:
        """A corrupt credentials file is a fault, not absence → CredentialsUnreadableError."""
        from pathlib import Path

        creds = tmp_path / ".reporails" / "credentials.yml"  # type: ignore[operator]
        creds.parent.mkdir(parents=True)
        creds.write_text("api_key: [unterminated", encoding="utf-8")
        monkeypatch.setattr(Path, "home", lambda: tmp_path)
        with pytest.raises(CredentialsUnreadableError):
            stored_credential()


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
    def test_keyed_free_429_writes_no_cooldown_entry(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import json

        from reporails_cli.core.platform.adapters import rate_cooldown
        from reporails_cli.core.platform.dto.diagnostics import FunnelError

        err = FunnelError(error="rate_limit_exceeded", tier="free", reset_in=600)
        monkeypatch.setattr(rate_cooldown.time, "time", lambda: 0.0)
        rate_cooldown.record_cooldown("https://example.test", "rr_key", err)
        path = rate_cooldown._cooldown_path()
        assert not path.exists() or json.loads(path.read_text(encoding="utf-8")) == {}

    @pytest.mark.unit
    @pytest.mark.subsys_api
    def test_cooldown_never_exceeds_the_cap(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from reporails_cli.core.platform.adapters import rate_cooldown
        from reporails_cli.core.platform.dto.diagnostics import FunnelError

        err = FunnelError(error="rate_limit_exceeded", reset_in=10 * 86400)
        monkeypatch.setattr(rate_cooldown.time, "time", lambda: 0.0)
        rate_cooldown.record_cooldown("https://example.test", "", err)
        monkeypatch.setattr(rate_cooldown.time, "time", lambda: 1.0)
        stored = rate_cooldown.active_cooldown("https://example.test", "")
        assert stored is not None
        assert stored.reset_in <= rate_cooldown.MAX_COOLDOWN_SECONDS
        monkeypatch.setattr(rate_cooldown.time, "time", lambda: rate_cooldown.MAX_COOLDOWN_SECONDS + 1)
        assert rate_cooldown.active_cooldown("https://example.test", "") is None
