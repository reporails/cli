"""Review-part splitting of a release branch (scripts/review_parts.py).

Unit tier because the guarantee is pure partition logic plus git plumbing
over a throwaway repo that no upper tier builds.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "review_parts.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("review_parts", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["review_parts"] = module
    spec.loader.exec_module(module)
    return module


rp = _load()


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _commit(repo: Path, files: dict[str, str], message: str) -> None:
    for name, body in files.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """main: base, c1, c2, merge(side: s1, s2), c3; two new files per commit."""
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _commit(root, {"base.txt": "base\n"}, "base")
    _git(root, "tag", "base")
    _commit(root, {"src/a1.py": "a\n", "src/a2.py": "a\n"}, "c1")
    _commit(root, {"src/b1.py": "b\n", "src/b2.py": "b\n"}, "c2")
    _git(root, "checkout", "-q", "-b", "side")
    _commit(root, {"side/s1.py": "s\n", "side/s1b.py": "s\n"}, "s1")
    _commit(root, {"side/s2.py": "s\n", "side/s2b.py": "s\n"}, "s2")
    _git(root, "checkout", "-q", "main")
    _git(root, "merge", "-q", "--no-ff", "-m", "merge side", "side")
    _commit(root, {"src/c1.py": "c\n", "src/c2.py": "c\n"}, "c3")
    return root


def _range_shas(repo: Path) -> set[str]:
    return set(_git(repo, "rev-list", "base..HEAD").split())


def _plan_shas(parts: list[object]) -> set[str]:
    return {sha for part in parts for sha, _ in part.commits}  # type: ignore[attr-defined]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/review_parts.py")
def test_large_caps_give_one_part_covering_every_commit(repo: Path) -> None:
    parts, covered, total = rp.build_plan(repo, "base", "HEAD", 1000, 100000)
    assert len(parts) == 1
    assert total == len(_range_shas(repo))
    assert covered == total
    assert _plan_shas(parts) == _range_shas(repo)


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/review_parts.py")
def test_small_caps_split_into_parts_whose_union_is_the_branch(repo: Path) -> None:
    parts, covered, total = rp.build_plan(repo, "base", "HEAD", 3, 100000)
    assert len(parts) > 1
    assert _plan_shas(parts) == _range_shas(repo)
    assert covered == total
    side_shas = set(_git(repo, "rev-list", "main~1^2", "--not", "base").split())
    assert side_shas
    assert side_shas <= _plan_shas(parts)
    over = [p.id for p in parts if p.files > 3]
    assert over == []


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/review_parts.py")
def test_oversized_single_commit_splits_by_path_and_shares_the_commit(tmp_path: Path) -> None:
    root = tmp_path / "big"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _commit(root, {"base.txt": "base\n"}, "base")
    _git(root, "tag", "base")
    files = {f"alpha/f{i}.py": "x\n" for i in range(4)}
    files.update({f"beta/f{i}.py": "x\n" for i in range(4)})
    _commit(root, files, "huge")
    huge = _git(root, "rev-parse", "HEAD")
    parts, covered, total = rp.build_plan(root, "base", "HEAD", 5, 100000)
    assert [p.paths[0].split("/")[0] for p in parts] == ["alpha", "beta"]
    assert [sorted(sha for sha, _ in p.commits) for p in parts] == [[huge], [huge]]
    assert (covered, total) == (1, 1)
    assert sorted(f for p in parts for f in p.paths) == sorted(files)


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/review_parts.py")
def test_stage_leaves_exactly_the_part_as_uncommitted_changes(repo: Path, tmp_path: Path) -> None:
    parts, _, _ = rp.build_plan(repo, "base", "HEAD", 3, 100000)
    part = parts[1]
    expected = sorted(_git(repo, "diff", "--name-only", "--no-renames", part.from_sha, part.to_sha).split())
    assert expected
    worktree = tmp_path / "stage"
    rp.stage_part(repo, part, worktree)
    staged = sorted(_git(worktree, "diff", "--name-only").split())
    assert staged == expected
    assert _git(worktree, "rev-parse", "HEAD") == part.from_sha


@pytest.fixture
def feature_repo(tmp_path: Path) -> Path:
    """main: base; feature (checked out): one commit adding one 50-line file."""
    root = tmp_path / "feature"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    _commit(root, {"base.txt": "base\n"}, "base")
    _git(root, "checkout", "-q", "-b", "feature")
    _commit(root, {"big/huge.txt": "line\n" * 50}, "huge file")
    return root


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/review_parts.py")
def test_plan_marks_a_part_over_the_line_cap_and_counts_it(
    feature_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = rp.main(["plan", "--repo", str(feature_repo), "--base", "main", "--max-lines", "10"])
    lines = capsys.readouterr().out.splitlines()
    assert code == 0
    assert "  OVER CAP: 1 files, 50 lines (single file big/huge.txt)" in lines
    assert lines[-1].endswith("in 1 parts, 1 over cap")
    assert lines[-1].startswith("covered 1/1 commits")


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/review_parts.py")
def test_plan_json_flags_the_over_cap_part(feature_repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rp.main(["plan", "--repo", str(feature_repo), "--max-lines", "10", "--format", "json"])
    plan = json.loads(capsys.readouterr().out)
    assert plan["over_cap"] == 1
    assert [p["over_cap"] for p in plan["parts"]] == [True]


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/review_parts.py")
def test_part_within_the_caps_is_not_marked(feature_repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rp.main(["plan", "--repo", str(feature_repo)])
    out = capsys.readouterr().out
    assert "OVER CAP" not in out
    assert out.splitlines()[-1].endswith("in 1 parts, 0 over cap")


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/review_parts.py")
def test_plan_and_stage_default_the_base_to_the_merge_base_with_main(
    feature_repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = _git(feature_repo, "rev-parse", "main")
    plan_code = rp.main(["plan", "--repo", str(feature_repo)])
    assert f"commits of {base}..HEAD" in capsys.readouterr().out
    worktree = tmp_path / "stage"
    stage_code = rp.main(["stage", "p1", "--repo", str(feature_repo), "--worktree", str(worktree)])
    assert (plan_code, stage_code) == (0, 0)
    assert _git(worktree, "diff", "--name-only") == "big/huge.txt"


@pytest.mark.unit
@pytest.mark.subsys_gates
@pytest.mark.module("scripts/review_parts.py")
def test_stage_refuses_a_dirty_worktree_and_unknown_base(repo: Path, tmp_path: Path) -> None:
    parts, _, _ = rp.build_plan(repo, "base", "HEAD", 3, 100000)
    worktree = tmp_path / "stage"
    rp.stage_part(repo, parts[0], worktree)
    with pytest.raises(rp.ReviewPartsError, match="local changes"):
        rp.stage_part(repo, parts[1], worktree)
    assert rp.main(["plan", "--repo", str(repo), "--base", "no-such-rev"]) == 2
