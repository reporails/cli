"""The notice for a named file no agent loads claims a score only when the run can score it."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.interfaces.cli.check_notices import _emit_unlisted_files

pytestmark = [pytest.mark.unit, pytest.mark.subsys_classify]


def _notice(capsys: pytest.CaptureFixture[str], files: list[Path], root: Path) -> str:
    _emit_unlisted_files(RunContext(), files, root, root, "json", agent="claude")
    return capsys.readouterr().err.strip()


@pytest.mark.usefixtures("server_reachable")
def test_online_one_file_is_checked_and_scored_on_its_own(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert _notice(capsys, [tmp_path / "prompts" / "review.md"], tmp_path) == (
        "prompts/review.md is not loaded by Claude Code; checked and scored on its own, without cross-file findings."
    )


@pytest.mark.parametrize("several", [False, True], ids=["one-file", "several-files"])
def test_offline_the_notice_claims_no_score(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, several: bool
) -> None:
    monkeypatch.setenv("AILS_OFFLINE", "1")
    files = [tmp_path / "a.md", tmp_path / "b.md"] if several else [tmp_path / "a.md"]

    message = _notice(capsys, files, tmp_path)

    assert "not loaded by Claude Code" in message
    assert "on its own, without cross-file findings." in message
    assert "scored" not in message
