"""The MCP project folder: the agent's `path`, then its first root, then `AILS_PROJECT_DIR`, else a refusal."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from reporails_cli.interfaces.mcp.project_folder import resolve_project_folder

pytestmark = [pytest.mark.unit, pytest.mark.subsys_server]


def _ctx(*uris: str, capable: bool = True) -> Any:
    """A tool context whose agent lists `uris` as roots (or declares no roots capability)."""

    async def list_roots() -> Any:
        return SimpleNamespace(roots=[SimpleNamespace(uri=u) for u in uris])

    caps = SimpleNamespace(roots=SimpleNamespace() if capable else None)
    return SimpleNamespace(session=SimpleNamespace(client_capabilities=caps, list_roots=list_roots))


def _resolve(path: str, ctx: Any = None) -> Any:
    return asyncio.run(resolve_project_folder(path, ctx))


@pytest.fixture(autouse=True)
def _no_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AILS_PROJECT_DIR", raising=False)


def _forbid_working_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: object, **_k: object) -> str:
        raise AssertionError("the server's working folder was read")

    monkeypatch.setattr(Path, "cwd", boom)
    monkeypatch.setattr(os, "getcwd", boom)
