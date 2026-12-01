"""An `expect: present` rule that follows imports counts required text written in an imported file."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.subsys_cli_ux,
    pytest.mark.skipif(shutil.which("git") is None, reason="needs git"),
]

COMMITTED_RULE = "CPACK:G:0001"
ANY_RULE = "CPACK:G:0002"


def _rule(root: Path, slug: str, rule_id: str, match: str) -> None:
    """A package rule that follows imports and expects `Security contact:` present; `match` is its frontmatter."""
    folder = root / ".ails" / "packages" / "cpack" / slug
    folder.mkdir(parents=True)
    (folder / "rule.md").write_text(
        f"---\nid: {rule_id}\nslug: {slug}\ntitle: {slug}\ncategory: governance\ntype: deterministic\n"
        f"severity: low\n{match}---\n# {slug}\n\nThe main instruction file names it.\n",
        encoding="utf-8",
    )
    check = rule_id.replace(":", ".")
    (folder / "checks.yml").write_text(
        f"checks:\n- id: {check}.file_in_scope\n  type: mechanical\n  check: file_exists\n"
        f"- id: {check}.contact\n  type: deterministic\n  follow_imports: true\n"
        "  pattern-regex: '(?i)security contact:'\n  expect: present\n"
        f'  message: "Missing {slug}"\n',
        encoding="utf-8",
    )


def _project(tmp_path: Path, *, ignored: bool) -> Path:
    """A committed project whose CLAUDE.md imports docs/local.md, the file holding the required text."""
    root = tmp_path / "proj"
    (root / "docs").mkdir(parents=True)
    (root / "CLAUDE.md").write_text("# Project\n\nRun tests before every commit.\n\n@docs/local.md\n", encoding="utf-8")
    (root / "docs" / "local.md").write_text(
        "Security contact: sec@example.com for every `vuln` report.\n", encoding="utf-8"
    )
    (root / ".gitignore").write_text("docs/\n" if ignored else "", encoding="utf-8")
    (root / ".ails").mkdir()
    (root / ".ails" / "config.yml").write_text("packages:\n  - cpack\n", encoding="utf-8")
    _rule(root, "security-contact", COMMITTED_RULE, "match: {vcs: committed}\n")
    _rule(root, "any-contact", ANY_RULE, "")
    git = ["git", "-C", str(root), "-c", "user.email=a@b.c", "-c", "user.name=t"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "CLAUDE.md", ".gitignore", ".ails"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "init"], check=True)
    return root


def _rules_on_claude(root: Path, tmp_path: Path) -> set[str]:
    """The rules `ails check` reports on CLAUDE.md, from the real binary of this environment."""
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}
    ails = Path(sys.executable).parent / "ails"
    result = subprocess.run(
        [str(ails), "check", ".", "--offline", "-f", "json"],
        capture_output=True, text=True, env=env, cwd=root, check=False,
    )  # fmt: skip
    payload = json.loads(result.stdout)
    return {f["rule"] for f in payload["files"]["CLAUDE.md"]["findings"]}


def test_a_committed_import_counts_for_a_committed_only_rule(tmp_path: Path) -> None:
    root = _project(tmp_path, ignored=False)

    assert COMMITTED_RULE not in _rules_on_claude(root, tmp_path)


def test_a_git_ignored_import_does_not_count_for_a_committed_only_rule(tmp_path: Path) -> None:
    root = _project(tmp_path, ignored=True)

    assert COMMITTED_RULE in _rules_on_claude(root, tmp_path)


@pytest.mark.parametrize("ignored", [False, True])
def test_a_rule_open_to_every_file_counts_the_import_either_way(tmp_path: Path, ignored: bool) -> None:
    root = _project(tmp_path, ignored=ignored)

    assert ANY_RULE not in _rules_on_claude(root, tmp_path)
