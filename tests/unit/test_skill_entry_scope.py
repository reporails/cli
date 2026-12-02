"""Entry-scoped skill checks judge a skill's entry file only."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from reporails_cli.core.discovery.exclusions import load_run_exclusions
from reporails_cli.core.platform.config.run_context import RunContext

RULES = Path(__file__).resolve().parents[2] / "framework" / "rules" / "core"
GOOD = "---\nname: wrong\ndescription: does a thing\n---\nbody\n"
GATES = "---\nname: foo\ndescription: d\ndisable-model-invocation: true\nuser-invocable: false\n---\nbody\n"


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _ids(findings: list, rel: str) -> set[str]:
    return {f.rule for f in findings if f.file.replace("\\", "/").endswith(rel)}


def _skill_md_checks() -> list[tuple[str, dict]]:
    out = []
    for yml in sorted(RULES.glob("*/checks.yml")):
        for chk in (yaml.safe_load(yml.read_text(encoding="utf-8")) or {}).get("checks", []):
            args = chk.get("args") or {}
            text = " ".join([str(args.get("path", "")), *map(str, (chk.get("paths") or {}).get("include", []))])
            if (
                "SKILL.md" in text
                or chk.get("check") == "frontmatter_matches_dirname"
                or (chk["id"].startswith("CORE.C.0057.") and chk.get("type") == "deterministic")
            ):
                out.append((chk["id"], chk))
    return out


@pytest.mark.unit
@pytest.mark.subsys_lint
@pytest.mark.parametrize("expect", ["present", "absent"])
def test_entry_only_check_with_no_entry_in_scope_yields_no_violation(tmp_path: Path, expect: str) -> None:
    from reporails_cli.core.lint.mechanical.runner import dispatch_single_check
    from reporails_cli.core.platform.dto.models import Category, Check, ClassifiedFile, Rule, RuleType

    entry = _write(tmp_path, ".claude/skills/foo/SKILL.md", GOOD.replace("wrong", "foo"))
    inner = _write(tmp_path, ".claude/skills/foo/sub/SKILL.md", GOOD)
    cf = ClassifiedFile(path=inner, file_type="skill", properties={"skill": str(entry.parent)})
    check = Check(
        id="T.entry",
        type="mechanical",
        check="frontmatter_matches_dirname",
        args={"entry_only": True, "path": "**/SKILL.md"},
        expect=expect,
    )
    rule = Rule(id="T:1", title="t", category=Category.STRUCTURE, type=RuleType.MECHANICAL, checks=[check])
    violation, result = dispatch_single_check(
        RunContext(),
        check,
        rule,
        tmp_path,
        [cf],
        location="loc",
        exclusions=load_run_exclusions(RunContext().project_config(tmp_path), tmp_path),
    )
    assert violation is None
    assert result is None
