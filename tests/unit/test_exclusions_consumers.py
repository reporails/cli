"""The run's exclusion set reaches heal, the glob check, the section suggestions and the atom-cap route."""

from __future__ import annotations

from pathlib import Path
from typing import Any


from reporails_cli.core.pipeline.mapping import map_instruction_files
from reporails_cli.core.platform.adapters.payload import project_payload
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.pipeline import MapStamp
from tests.fake_daemon import FakeDaemonTransport
from tests.fake_models import no_models


class _Console:
    def print(self, *_a: Any, **_k: Any) -> None:
        pass


def _config(project: Path, body: str) -> None:
    (project / ".ails").mkdir(exist_ok=True)
    (project / ".ails" / "config.yml").write_text(body, encoding="utf-8")


def _gs_project(tmp_path: Path, big_lines: int = 0) -> Path:
    project = tmp_path / "proj"
    (project / "ext").mkdir(parents=True)
    _config(project, "generic_scanning: true\nexclude_dirs: [ext]\n")
    (project / "CLAUDE.md").write_text(
        "# Proj\n\nAlways run the tests before pushing.\n\n@ext/big.md\n", encoding="utf-8"
    )
    body = "".join(f"Always keep rule number {i} in mind when editing module {i}.\n\n" for i in range(big_lines or 3))
    (project / "ext" / "big.md").write_text(body, encoding="utf-8")
    return project


def _route_fixture(tmp_path: Path) -> tuple[Path, int, int]:
    """A project whose `CLAUDE.md` imports `@ext/big.md`; the atoms with and without `ext/` as its own file."""
    project = _gs_project(tmp_path, big_lines=40)
    with_ext = map_instruction_files(
        RunContext(),
        project,
        [project / "CLAUDE.md", project / "ext" / "big.md"],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    alone = map_instruction_files(
        RunContext(),
        project,
        [project / "CLAUDE.md"],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    return (
        project,
        len(project_payload(with_ext, RunContext().home().anchors(project))["atoms"]),
        len(project_payload(alone, RunContext().home().anchors(project))["atoms"]),
    )
