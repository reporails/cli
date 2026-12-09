"""`ails check --heal` fixes each finding at the place it names, lists decisions, and puts back a file that departs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from reporails_cli.core.pipeline.mapping import map_instruction_files
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.diagnostics import LocationFinding, RemediationWorkflow, WorkflowLocation
from reporails_cli.core.platform.dto.pipeline import MapStamp
from tests.fake_daemon import FakeDaemonTransport
from tests.fake_models import no_models
from tests.keyed_heal import keyed_fixes

pytestmark = [
    pytest.mark.unit,
    pytest.mark.subsys_heal,
    pytest.mark.module(
        "src/reporails_cli/core/heal/apply.py",
        "src/reporails_cli/interfaces/cli/heal.py",
    ),
]

DOC = """# Demo

Always run the **linter** before you commit.

Never edit **generated** files by hand.

Run build.sh before every commit.

Open settings.json and edit it.
"""


ALL = ((3, "unbold", "bold"), (7, "code", "format"), (9, "code", "format"))


class _Console:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def print(self, msg: str = "") -> None:
        self.lines.append(msg)


def _run(
    tmp_path: Path,
    *rows: tuple[int, str, str],
    text: str = DOC,
    dry_run: bool = False,
    suppressed: dict[Path, set[int]] | None = None,
    allowed: bool = True,
) -> tuple[Any, Path]:
    """Heal `CLAUDE.md` with a workflow of `(line, op, rule)` rows, each on the one atom of its line."""
    path = tmp_path / "CLAUDE.md"
    if not path.exists():
        path.write_bytes(text.encode())
    m = map_instruction_files(
        RunContext(),
        tmp_path,
        [path],
        daemon=FakeDaemonTransport(),
        models=no_models(),
        stamp=MapStamp(),
    )
    items = tuple(LocationFinding(rule, str(path), line, _pi(m, line), op) for line, op, rule in rows)
    wf = RemediationWorkflow(locations=(WorkflowLocation(1, "main", "main", "always", (str(path),), "", items),))
    res = keyed_fixes(
        RunContext(),
        m,
        tmp_path,
        wf,
        dry_run=dry_run,
        allowed_files=[path] if allowed else [],
        suppressed=suppressed or {},
    )
    return res, path


def _pi(m: Any, line: int) -> int | None:
    return next((a.position_index for a in m.atoms if a.line == line), None)


def _heal_cli(tmp_path: Path) -> Any:
    from typer.testing import CliRunner

    from reporails_cli.interfaces.cli.main import app

    return CliRunner().invoke(app, ["check", str(tmp_path), "--heal"])


@pytest.mark.subsys_cli_ux
@pytest.mark.unit
@pytest.mark.subsys_heal
def test_heal_with_the_server_unreachable_says_no_fixes_arrived_not_pro(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A signed-in run whose server cannot be reached changes nothing and does not ask for a Pro account."""
    path = tmp_path / "CLAUDE.md"
    path.write_text(DOC)
    monkeypatch.setenv("AILS_API_KEY", "k")
    monkeypatch.setenv("AILS_SERVER_URL", "http://127.0.0.1:9")
    result = _heal_cli(tmp_path)
    assert path.read_text() == DOC
    assert "Pro account" not in result.output
    assert "sent no fixes" in result.output


def _hand_map(*files: Path) -> tuple[Any, RemediationWorkflow]:
    """A map with one `build.sh` atom on line 2 of each file, and a workflow with a `code` row on each."""
    from reporails_cli.core.platform.dto.ruleset import Atom, RulesetMap

    atoms = tuple(
        Atom(
            line=2,
            text="Run build.sh before every commit.",
            plain_text="Run build.sh before every commit.",
            kind="paragraph",
            charge="IMPERATIVE",
            charge_value=1,
            modality="imperative",
            specificity="named",
            unformatted_code=["build.sh"],
            file_path=str(f),
        )
        for f in files
    )
    rmap = RulesetMap(schema_version="1", embedding_model="m", generated_at="now", files=(), atoms=atoms)
    items = tuple(LocationFinding("format", str(f), 2, 0, "code") for f in files)
    wf = RemediationWorkflow(locations=(WorkflowLocation(1, "main", "main", "always", (), "", items),))
    return rmap, wf
