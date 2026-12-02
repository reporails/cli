"""The release workflow stamps the Action's `version` default with the released version."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
ACTION = ROOT / "action" / "action.yml"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"


def _stamp_script() -> str:
    workflow = yaml.safe_load(RELEASE.read_text(encoding="utf-8"))
    for step in workflow["jobs"]["tag"]["steps"]:
        if step.get("name") == "Stamp the Action's default version":
            return step["run"]
    raise AssertionError("the release workflow has no step that stamps the Action's version default")


def _stamp_lines(script: str) -> str:
    """The script up to the git commands: the part that edits and checks action.yml."""
    return script.split("git config", 1)[0]
