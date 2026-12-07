"""Unit tests for project config loading, package paths, and multi-source rule loading."""

from __future__ import annotations

from pathlib import Path

import pytest

from reporails_cli.core.platform.config.run_context import RunContext

pytestmark = pytest.mark.module("src/reporails_cli/core/platform/rules/registry.py")


def _write_global_config(content: str) -> None:
    """Write the isolated home's `~/.reporails/config.yml`."""
    home = Path.home() / ".reporails"
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.yml").write_text(content, encoding="utf-8")


# Helper to create a minimal rule.md file with frontmatter (new coordinate format)
RULE_MD_TEMPLATE = """\
---
id: "{rule_id}"
title: {title}
category: structure
type: deterministic
level: L2
slug: {slug}
targets: '{{{{instruction_files}}}}'
backed_by:
  - anthropic-docs
---

# {title}

Test rule content.
"""


def _create_rule(directory: Path, rule_id: str, title: str) -> None:
    """Create a minimal rule.md file in a slug directory."""
    slug = title.lower().replace(" ", "-")
    rule_dir = directory / slug
    rule_dir.mkdir(parents=True, exist_ok=True)
    (rule_dir / "rule.md").write_text(RULE_MD_TEMPLATE.format(rule_id=rule_id, title=title, slug=slug))


class TestPackageRuleBehaviour:
    """A package rule is a first-class rule: own ID prefix, fresh reads, `depends_on` honoured."""

    @staticmethod
    def _project(tmp_path: Path) -> Path:
        project = tmp_path / "project"
        (project / ".ails").mkdir(parents=True)
        (project / ".ails" / "config.yml").write_text("packages:\n  - mypack\n")
        return project

    @pytest.mark.subsys_platform
    @pytest.mark.unit
    @pytest.mark.subsys_cli_ux
    def test_another_known_agents_package_rule_is_dropped(self, tmp_path: Path) -> None:
        from reporails_cli.core.platform.rules.registry import load_rules

        project = self._project(tmp_path)
        _create_rule(project / ".ails" / "packages" / "mypack", "CODEX:S:0999", "Codex Pack")
        assert "CODEX:S:0999" not in load_rules(
            RunContext(), project=RunContext().configured_root(project), agent="claude"
        )
        assert "CODEX:S:0999" in load_rules(RunContext(), project=RunContext().configured_root(project), agent="codex")
