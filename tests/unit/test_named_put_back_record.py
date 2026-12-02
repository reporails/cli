"""A file named on the command line or in `validate(targets=...)` is checked inside a left-out folder."""

from __future__ import annotations

from pathlib import Path




def _project(tmp_path: Path) -> Path:
    project = tmp_path / "proj"
    (project / ".ails").mkdir(parents=True)
    for name in ("x", "y"):
        (project / "packages" / name).mkdir(parents=True)
        (project / "packages" / name / "CLAUDE.md").write_text(f"# {name}\n\nAlways run the tests.\n", encoding="utf-8")
    return project
