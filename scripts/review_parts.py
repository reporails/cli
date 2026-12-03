"""Split a release branch into review parts that each fit one review pass.

This script walks the branch's first-parent commits, groups consecutive
commits into parts under a file cap and a line cap, splits a single oversized
commit by path, and stages one part as the uncommitted diff of a detached
worktree, so a reviewer reading that working tree's diff reads exactly that
part. A part that still exceeds a cap (one file larger than the line cap) is
marked OVER CAP in the plan; it needs a file-level read.

    uv run python scripts/review_parts.py plan [--base <rev>] [--head HEAD]
    uv run python scripts/review_parts.py stage <part-id> --worktree <dir> [--base <rev>]

``--base`` defaults to the merge-base of ``main`` and ``--head``.
``plan`` exits 1 when the parts do not cover every commit of ``base..head``.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

DEFAULT_MAX_FILES = 60
DEFAULT_MAX_LINES = 3000

# path -> changed lines (added + deleted; binary files count 0 lines)
Stat = dict[str, int]
StatFn = Callable[[str, str], Stat]


class ReviewPartsError(Exception):
    """A refusal: the message names the problem."""


@dataclass(frozen=True)
class Part:
    """One review pass: the diff ``from_sha``..``to_sha``, optionally path-filtered."""

    id: str
    from_sha: str
    to_sha: str
    paths: tuple[str, ...]
    files: int
    lines: int
    over_cap: bool = False
    commits: tuple[tuple[str, str], ...] = ()


# --- pure logic -----------------------------------------------------------


def parse_numstat(text: str) -> Stat:
    """Parse ``git diff --numstat -z --no-renames`` output into path -> changed lines."""
    stat: Stat = {}
    for record in text.split("\0"):
        if not record:
            continue
        added, _, rest = record.partition("\t")
        deleted, _, path = rest.partition("\t")
        lines = (int(added) if added.isdigit() else 0) + (int(deleted) if deleted.isdigit() else 0)
        stat[path] = lines
    return stat


def fits(stat: Stat, max_files: int, max_lines: int) -> bool:
    """True when a diff stays within both caps."""
    return len(stat) <= max_files and sum(stat.values()) <= max_lines


def _key(path: str, level: int) -> str:
    parts = path.split("/")
    if level >= 3 or len(parts) <= level:
        return path
    return "/".join(parts[:level])


def split_paths(stat: Stat, max_files: int, max_lines: int, level: int = 1) -> list[list[str]]:
    """Group paths by top directory, then second level, then file; pack groups up to the caps."""
    groups: dict[str, list[str]] = {}
    for path in sorted(stat):
        groups.setdefault(_key(path, level), []).append(path)
    packs: list[list[str]] = []
    current: list[str] = []
    current_lines = 0
    for members in groups.values():
        sub = {p: stat[p] for p in members}
        if not fits(sub, max_files, max_lines) and level < 3 and len(members) > 1:
            if current:
                packs.append(current)
                current, current_lines = [], 0
            packs.extend(split_paths(sub, max_files, max_lines, level + 1))
            continue
        group_lines = sum(sub.values())
        if current and (len(current) + len(members) > max_files or current_lines + group_lines > max_lines):
            packs.append(current)
            current, current_lines = [], 0
        current.extend(members)
        current_lines += group_lines
    if current:
        packs.append(current)
    return packs


def partition(base: str, commits: Sequence[str], stat_fn: StatFn, max_files: int, max_lines: int) -> list[Part]:
    """Group consecutive first-parent commits into parts; commits are oldest first."""
    parts: list[Part] = []
    start = base
    end: str | None = None

    def close(frm: str, to: str, paths: tuple[str, ...], stat: Stat) -> None:
        parts.append(
            Part(
                id=f"p{len(parts) + 1}",
                from_sha=frm,
                to_sha=to,
                paths=paths,
                files=len(stat),
                lines=sum(stat.values()),
                over_cap=not fits(stat, max_files, max_lines),
            )
        )

    for commit in commits:
        stat = stat_fn(start, commit)
        if fits(stat, max_files, max_lines):
            end = commit
            continue
        if end is not None:
            close(start, end, (), stat_fn(start, end))
            start, end = end, None
            stat = stat_fn(start, commit)
            if fits(stat, max_files, max_lines):
                end = commit
                continue
        for pack in split_paths(stat, max_files, max_lines):
            close(start, commit, tuple(pack), {p: stat[p] for p in pack})
        start = commit
    if end is not None:
        close(start, end, (), stat_fn(start, end))
    return parts


def coverage(parts: Sequence[Part], all_commits: Sequence[str]) -> tuple[int, int]:
    """Return (commits covered by the parts' union, commits in the range)."""
    covered = {sha for part in parts for sha, _ in part.commits}
    return len(covered & set(all_commits)), len(set(all_commits))


def over_cap_note(part: Part) -> str:
    """The marker line for a part over a cap, naming the single file when there is one."""
    single = f" (single file {part.paths[0]})" if part.files == 1 and part.paths else ""
    return f"OVER CAP: {part.files} files, {part.lines} lines{single}"


def render_text(parts: Sequence[Part], base: str, head: str, covered: int, total: int) -> str:
    """Plain-text plan: one block per part, then the covered line."""
    out: list[str] = []
    for part in parts:
        scope = f"{len(part.paths)} paths" if part.paths else "all paths"
        out.append(
            f"{part.id}: {part.from_sha[:10]}..{part.to_sha[:10]} "
            f"files={part.files} lines={part.lines} ({scope}) commits={len(part.commits)}"
        )
        if part.over_cap:
            out.append(f"  {over_cap_note(part)}")
        if part.paths:
            out.append(f"  paths: {', '.join(part.paths)}")
        out.extend(f"  {sha[:10]} {subject}" for sha, subject in part.commits)
    over = sum(1 for p in parts if p.over_cap)
    out.append(f"covered {covered}/{total} commits of {base}..{head} in {len(parts)} parts, {over} over cap")
    return "\n".join(out)


def render_json(parts: Sequence[Part], base: str, head: str, covered: int, total: int) -> str:
    """The same plan as JSON."""
    return json.dumps(
        {
            "base": base,
            "head": head,
            "covered": covered,
            "total": total,
            "over_cap": sum(1 for p in parts if p.over_cap),
            "parts": [
                {
                    "id": p.id,
                    "from": p.from_sha,
                    "to": p.to_sha,
                    "paths": list(p.paths),
                    "files": p.files,
                    "lines": p.lines,
                    "over_cap": p.over_cap,
                    "over_cap_note": over_cap_note(p) if p.over_cap else "",
                    "commits": [{"sha": s, "subject": t} for s, t in p.commits],
                }
                for p in parts
            ],
        },
        indent=2,
    )


# --- git wrappers ---------------------------------------------------------


def _git(repo: Path, *args: str, stdin: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        input=stdin,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ReviewPartsError(f"git {' '.join(args[:3])} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def _git_text(repo: Path, *args: str) -> str:
    return _git(repo, *args).decode()


def resolve(repo: Path, rev: str) -> str:
    """Resolve a revision to a commit sha, refusing an unknown one."""
    try:
        return _git_text(repo, "rev-parse", "--verify", f"{rev}^{{commit}}").strip()
    except ReviewPartsError as exc:
        raise ReviewPartsError(f"unknown revision '{rev}': {exc}") from exc


def default_base(repo: Path, head: str) -> str:
    """The merge-base of ``main`` and ``head``, refusing when there is none."""
    try:
        return _git_text(repo, "merge-base", "main", head).strip()
    except ReviewPartsError as exc:
        raise ReviewPartsError(f"no --base given and no merge-base of main and {head}: {exc}") from exc


def make_stat_fn(repo: Path) -> StatFn:
    """Diff stat between two commits, memoized."""
    cache: dict[tuple[str, str], Stat] = {}

    def stat(a: str, b: str) -> Stat:
        if (a, b) not in cache:
            cache[(a, b)] = parse_numstat(_git_text(repo, "diff", "--numstat", "-z", "--no-renames", a, b))
        return cache[(a, b)]

    return stat


def commits_between(repo: Path, frm: str, to: str) -> list[tuple[str, str]]:
    """Every commit in ``frm..to`` (merged-in side commits included) as (sha, subject)."""
    text = _git_text(repo, "log", "--format=%H%x09%s", f"{frm}..{to}")
    result: list[tuple[str, str]] = []
    for line in text.splitlines():
        sha, _, subject = line.partition("\t")
        if sha:
            result.append((sha, subject))
    return result


def build_plan(repo: Path, base: str, head: str, max_files: int, max_lines: int) -> tuple[list[Part], int, int]:
    """Plan the parts; returns (parts, covered, total)."""
    base_sha = resolve(repo, base)
    head_sha = resolve(repo, head)
    chain = _git_text(repo, "rev-list", "--first-parent", "--reverse", f"{base_sha}..{head_sha}").split()
    planned = partition(base_sha, chain, make_stat_fn(repo), max_files, max_lines)
    parts = [replace(part, commits=tuple(commits_between(repo, part.from_sha, part.to_sha))) for part in planned]
    total_shas = _git_text(repo, "rev-list", f"{base_sha}..{head_sha}").split()
    covered, total = coverage(parts, total_shas)
    return parts, covered, total


def stage_part(repo: Path, part: Part, worktree: Path) -> None:
    """Check out ``part.from_sha`` in a detached worktree and apply the part's diff uncommitted."""
    if worktree.exists():
        if not (worktree / ".git").exists():
            raise ReviewPartsError(f"{worktree} exists and is not a git worktree")
        if _git_text(worktree, "status", "--porcelain").strip():
            raise ReviewPartsError(f"worktree {worktree} has local changes; refusing to reuse it")
        _git(worktree, "checkout", "--detach", part.from_sha)
    else:
        _git(repo, "worktree", "add", "--detach", str(worktree), part.from_sha)
    diff_args = ["diff", "--binary", "--no-renames", part.from_sha, part.to_sha]
    if part.paths:
        diff_args += ["--", *[f":(literal){p}" for p in part.paths]]
    patch = _git(repo, *diff_args)
    if patch:
        _git(worktree, "apply", "--binary", "-", stdin=patch)
    untracked = _git(worktree, "ls-files", "--others", "--exclude-standard", "-z")
    new = [p for p in untracked.decode().split("\0") if p]
    if new:
        _git(worktree, "add", "--intent-to-add", "--", *new)


# --- CLI ------------------------------------------------------------------


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Split a release branch into review parts.")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "stage"):
        p = sub.add_parser(name)
        if name == "stage":
            p.add_argument("part_id")
            p.add_argument("--worktree", required=True, type=Path)
        p.add_argument("--base", default=None, help="default: merge-base of main and --head")
        p.add_argument("--head", default="HEAD")
        p.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES)
        p.add_argument("--max-lines", type=int, default=DEFAULT_MAX_LINES)
        p.add_argument("--repo", type=Path, default=Path.cwd())
        if name == "plan":
            p.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point; returns the exit code."""
    args = _parser().parse_args(argv)
    try:
        base = args.base if args.base is not None else default_base(args.repo, args.head)
        parts, covered, total = build_plan(args.repo, base, args.head, args.max_files, args.max_lines)
        if args.command == "plan":
            render = render_json if args.format == "json" else render_text
            print(render(parts, base, args.head, covered, total))
            if covered < total:
                print(
                    f"refused: parts cover {covered} of {total} commits of {base}..{args.head}",
                    file=sys.stderr,
                )
                return 1
            return 0
        if covered < total:
            raise ReviewPartsError(f"parts cover {covered} of {total} commits; not staging")
        match = [p for p in parts if p.id == args.part_id]
        if not match:
            raise ReviewPartsError(f"unknown part '{args.part_id}'; plan has {', '.join(p.id for p in parts)}")
        stage_part(args.repo, match[0], args.worktree)
        print(f"worktree: {args.worktree}")
        print(f"part {match[0].id}: files={match[0].files} lines={match[0].lines}")
        for sha, subject in match[0].commits:
            print(f"  {sha[:10]} {subject}")
        return 0
    except ReviewPartsError as exc:
        print(f"review_parts: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
