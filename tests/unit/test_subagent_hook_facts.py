"""Each implemented agent's config.yml records how its hooks reach a sub-agent it starts."""

from __future__ import annotations

from pathlib import Path


from reporails_cli.core.platform.utils.utils import load_yaml_file

AGENTS = ("claude", "codex", "copilot", "cursor", "antigravity")
FACTS = ("fire_in_subagents", "identifies_agent", "extension_opt_out")
VALUES = {"yes", "no", "unconfirmed"}
RULES_DIR = Path(__file__).resolve().parents[2] / "framework" / "rules"


def _facts(agent: str) -> dict:
    config = load_yaml_file(RULES_DIR / agent / "config.yml")
    return config.get("subagent_hooks") or {}
