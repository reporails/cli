"""External path patterns (`~/...`, `/abs`, `C:/...`) resolved to the folders they stand for.

A pattern's `/projects/*/` segment is the project's folder under `~/.claude/projects/`, and its `/synced/*/`
segment is the folder of the signed-in claude.ai account under `~/.claude/skills/synced/`.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath

from reporails_cli.core.platform.contract.glob_pattern import escape_glob, literal_segment

# The scope of the skills synced from the signed-in claude.ai account.
SYNCED_SCOPE = "synced"
_PROJECT_SEGMENT = "/projects/*/"
_SYNCED_ACCOUNT_SEGMENT = "/synced/*/"


def resolve_external_pattern(pattern: str, project_folder: str, account: str | None) -> str | None:
    """An external pattern with its `/projects/*/` segment narrowed to `project_folder` and its `/synced/*/`
    segment to the signed-in account's folder `account`; None when the pattern names the account's folder and no
    account is signed in."""
    pattern = pattern.replace(_PROJECT_SEGMENT, f"/projects/{escape_glob(project_folder)}/")
    if _SYNCED_ACCOUNT_SEGMENT not in pattern:
        return pattern
    if account is None:
        return None
    return pattern.replace(_SYNCED_ACCOUNT_SEGMENT, f"/synced/{escape_glob(account)}/")


def anchor_head(pattern: str) -> str:
    """The text of a resolved external pattern's first segment that names where it is anchored (`~`, `~user`, the
    filesystem root or a drive), with a drive's separator restored."""
    head = PurePosixPath(pattern).parts[0]
    return head if head.startswith("~") else head + ("/" if head.endswith(":") else "")


def external_anchor(pattern: str, head: Path) -> tuple[Path, str]:
    """Split a resolved external pattern into the folder it is anchored at (`head`, the written-out first
    segment, then each leading segment that names a plain folder) and the glob left under it."""
    parts = PurePosixPath(pattern).parts
    anchor = head
    used = 1
    for segment in parts[1:-1]:
        folder = literal_segment(segment)
        if folder is None:
            break
        anchor /= folder
        used += 1
    return anchor, "/".join(parts[used:])
