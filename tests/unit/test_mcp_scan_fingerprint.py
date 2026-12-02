"""The change fingerprint `validate` compares between calls sees what can change its reply."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.mcp.scan_fingerprint import compute_scan_fingerprint


def scan_inputs_fingerprint(root: Path) -> str:
    """The fingerprint of a scan of `root` before any run has mapped a file."""
    return compute_scan_fingerprint(root, None, None, root, run=RunContext())[1]


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))  # Path.home() reads USERPROFILE on Windows
    monkeypatch.delenv("AILS_SERVER_URL", raising=False)
    root = tmp_path / "project"
    root.mkdir()
    (root / "CLAUDE.md").write_text(
        "# Project\n\nRun tests before committing.\n\nNever push to main.  \n", encoding="utf-8"
    )
    return root
