"""The lint sites that read a file decode it as they did before the shared reader."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.lint.regex.expect import file_below_min_lines

pytestmark = [pytest.mark.unit, pytest.mark.subsys_lint]


def test_min_lines_reads_through_a_bom_and_bad_bytes(tmp_path: Path) -> None:
    (tmp_path / "a.md").write_bytes(b"\xef\xbb\xbfone\n\xff\ntwo\n")
    assert file_below_min_lines("a.md", 4, tmp_path) is True
    assert file_below_min_lines("a.md", 3, tmp_path) is False
