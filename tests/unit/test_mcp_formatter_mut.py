"""Mutation-closing behavioral tests for formatters/mcp.py.

Drives `format_rule` with inputs that pin the correct output, so each test
reddens when its injected bug returns: the scope-line guard, the heading-strip
filter, and the one-sided-examples branch. (The compact-format helpers these
also covered — `_line_ref` / `_file_from_location` / `_compact_judgment` /
`_compact_delta` — were removed as dead code; the envelope is covered by
`test_mcp_validate_envelope.py`.)
"""

from __future__ import annotations

import pytest

from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.formatters.mcp import format_rule


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_format_rule_keeps_non_heading_title_mention() -> None:
    """Only the heading line matching the title is stripped; a body line that merely mentions
    the title survives — kills `and` -> `or` on the heading filter."""
    out = format_rule("CORE:S:0001", {"title": "Widget", "description": "# Widget\nThe Widget must be named."})
    assert "The Widget must be named." in out


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_format_rule_one_sided_examples_render() -> None:
    """A rule with only a pass example still renders it (not 'Examples: none') — kills `and` -> `or`
    on the both-absent guard."""
    out = format_rule("CORE:S:0001", {"title": "T", "examples": {"pass": "PB", "fail": None}})
    assert "PB" in out
    assert "Examples: none" not in out


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_explain_tool_returns_the_whole_rule_body_without_repeating_examples(monkeypatch, tmp_path) -> None:
    """MCP `explain` gives the agent the rule's full body (it was cut at 500 characters, which
    dropped every bundled rule's later antipatterns) and stops before the Pass / Fail section,
    whose examples render on their own."""
    from reporails_cli.interfaces.mcp.rule_tools import explain_tool

    d = tmp_path / "core" / "core-s-0902"
    d.mkdir(parents=True)
    filler = " ".join(f"word{i}" for i in range(120))
    (d / "rule.md").write_text(
        '---\nid: "CORE:S:0902"\ntitle: "Rule"\ncategory: structure\ntype: deterministic\n'
        "slug: core-s-0902\nmatch:\n  type: main\n---\n"
        f"{filler}\n\n## Antipatterns\n\n- **Late antipattern**: past character 500.\n\n"
        "## Pass / Fail\n\n### Pass\n\n~~~~markdown\nUse `ruff`.\n~~~~\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(RunContext, "rules_root", lambda _self: tmp_path)
    out = explain_tool(RunContext(), "CORE:S:0902")
    assert isinstance(out, str)
    assert "Late antipattern" in out
    assert out.count("Use `ruff`.") == 1


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_format_rule_title_heading_strip_leaves_fenced_comment_lines() -> None:
    """Only the page's own level-1 title heading is dropped; a `# T` line inside a fenced
    example is code and stays."""
    desc = "# T rule\n\nBody.\n\n```bash\n# T rule install step\nmake\n```\n"
    out = format_rule("CORE:S:0999", {"title": "T rule", "description": desc})
    lines = out.splitlines()
    assert "# T rule" not in lines
    assert "# T rule install step" in lines


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_format_rule_title_heading_strip_counts_lines_after_frontmatter() -> None:
    """A description that opens with a `---` block loses its title heading, not the lines above it."""
    desc = "---\nid: x\n---\n# T rule\n\nBody line.\n"
    out = format_rule("CORE:S:0999", {"title": "T rule", "description": desc})
    assert "# T rule" not in out.splitlines()
    assert "Body line." in out
