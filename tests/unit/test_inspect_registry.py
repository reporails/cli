"""The agent registry the mapper reads skips configs it cannot use."""

from __future__ import annotations

from pathlib import Path




def _rules_dir(tmp_path: Path) -> Path:
    for name, text in (
        ("alpha", "agent: alpha\nfile_types: {}\n"),
        ("empty", ""),
        ("listy", "- not\n- a mapping\n"),
    ):
        (tmp_path / name).mkdir()
        (tmp_path / name / "config.yml").write_text(text, encoding="utf-8")
    return tmp_path
