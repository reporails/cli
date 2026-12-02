"""Entry-scoped skill checks judge a skill's entry file only."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from reporails_cli.core.mapper.skills import skill_entry_paths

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


@pytest.mark.unit
@pytest.mark.subsys_lint
def test_reference_file_is_not_an_entry() -> None:
    class CF:
        def __init__(self, path: str) -> None:
            self.path = Path(path)
            self.properties = {"skill": "/nowhere/skills/foo"}

    entries = skill_entry_paths([CF("/nowhere/skills/foo/SKILL.md"), CF("/nowhere/skills/foo/reference.md")])
    assert entries is not None
    assert {p.name for p in entries} == {"SKILL.md"}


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
