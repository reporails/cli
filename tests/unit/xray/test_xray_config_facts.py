"""Where the page says a hook or an MCP server is declared, and where an out-of-project link leads."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.xray_build import Frame
from reporails_cli.core.platform.dto.xray_sources import ArtifactFile
from reporails_cli.core.xray.artifacts import build_artifacts, left_out_files
from reporails_cli.core.xray.graph.hook_sources import _declared_hooks

pytestmark = [pytest.mark.unit, pytest.mark.subsys_xray]

SERVER = {"command": "x"}


def test_hook_config_named_under_home_is_read_where_it_lives(tmp_path: Path) -> None:
    hooks = Path.home() / ".claude" / "plugins" / "p" / "hooks" / "hooks.json"
    hooks.parent.mkdir(parents=True)
    hooks.write_text(json.dumps({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo hi"}]}]}}))
    listed = ArtifactFile(str(hooks), "hook", "plugin", "p", "hooks", None, None)
    shown = build_artifacts(RunContext(), [listed], {}, tmp_path, advertised={})
    frame = Frame(0.0, RunContext().home().anchors(tmp_path), {}, {}, {}, False, RunContext().expand_user)
    turned_off = RunContext().claude().hooks_switch(tmp_path)
    assert [(item.command, item.file) for item in _declared_hooks(turned_off, shown, frame)] == [
        ("echo hi", "~/.claude/plugins/p/hooks/hooks.json")
    ]


def test_a_link_out_of_the_project_leads_to_a_path_shown_under_home(tmp_path: Path) -> None:
    root = tmp_path / "proj"
    root.mkdir()
    target = Path.home() / "shared" / "CLAUDE.md"
    target.parent.mkdir()
    target.write_text("# shared\n")
    link = root / "CLAUDE.md"
    link.symlink_to(target)
    item = ArtifactFile(str(link), "instructions", "project", None, "CLAUDE.md", None, None)
    left_out = left_out_files(RunContext(), [item], RunContext().home().anchors(root))
    assert left_out[str(link)].outside == "~/shared/CLAUDE.md"
