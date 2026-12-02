"""Behavioral tests for the gated model-artifact fetch client.

An unset source fails with a clear "model bucket not provisioned" message (never
a crash, never a fabricated source); a configured source fetches + verifies each
artifact; a 401 drives the token-refresh/rotation path and retries; the weights
license notice is staged INSIDE the model bundle.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

import fetch_bundled_model as fbm  # noqa: E402


class _FakeResponse:
    def __init__(
        self,
        status_code: int,
        content: bytes = b"",
        json_body: dict | None = None,
        headers: dict | None = None,
    ):
        self.status_code = status_code
        self.content = content
        self.headers = headers or {"content-type": "application/octet-stream"}
        self._json = json_body or {}

    def json(self) -> dict:
        return self._json


class _FakeClient:
    """Minimal httpx.Client stand-in: scripted per-URL responses."""

    def __init__(self, responses: dict[str, list[_FakeResponse]]):
        self._responses = responses
        self.calls: list[tuple[str, str]] = []

    def get(self, url: str, headers: dict) -> _FakeResponse:
        self.calls.append((url, headers.get("Authorization", "")))
        queue = self._responses[url]
        return queue.pop(0) if len(queue) > 1 else queue[0]

    def __enter__(self) -> _FakeClient:
        return self

    def __exit__(self, *a) -> None:
        return None


@pytest.fixture
def bundle(tmp_path, monkeypatch):
    """Point the fetch client at a temp repo root + models dir with the licence files."""
    models = tmp_path / "src" / "reporails_cli" / "bundled" / "models"
    models.mkdir(parents=True)
    for name in fbm._BUNDLE_LICENSE_NAMES:
        (tmp_path / name).write_text(f"{name} text\n")
    monkeypatch.setattr(fbm, "_repo_root", lambda: tmp_path)
    monkeypatch.setattr(fbm, "_models_root", lambda: models)
    return tmp_path, models
