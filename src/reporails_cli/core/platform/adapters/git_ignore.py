"""Which project files git ignores: one `git check-ignore` per batch of paths, answers kept for the run."""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from pathlib import Path

from reporails_cli.core.platform.adapters.programs import run_program
from reporails_cli.core.platform.dto.ports import GitIgnored
from reporails_cli.core.platform.utils.git import git_root

logger = logging.getLogger(__name__)

_TIMEOUT = 30.0
# `git check-ignore` exits 0 when it listed an ignored path and 1 when none of the paths is ignored.
_ANSWERED = (0, 1)
# git names the one path it refuses (a path inside a submodule) and answers for none of the batch.
_REFUSED = re.compile(r"^fatal: Pathspec '(.+)' is in submodule", re.MULTILINE)


def git_check_ignore() -> GitIgnored:
    """`git check-ignore` over the working tree of a project. Implements `dto.ports.GitIgnored`.

    A path asked about once is answered from memory afterwards; build one per run.
    """
    answers: dict[tuple[Path, Path], bool] = {}

    def ignored(root: Path, paths: Sequence[Path]) -> frozenset[Path]:
        """The `paths` under `root` that git ignores, as they were given. A path behind a linked folder is ignored
        when git ignores the link itself or git ignores the path the link leads to inside `root`."""
        pending: dict[str, list[Path]] = {}
        in_repository = git_root(root) is not None
        for path in paths:
            if (root, path) in answers:
                continue
            answers[(root, path)] = False
            if not in_repository:
                continue
            for relative in (_relative_to_root(root, path), _resolved_inside_root(root, path)):
                if relative is not None and path not in pending.setdefault(relative.as_posix(), []):
                    pending[relative.as_posix()].append(path)
        for name in _query(root, list(pending)):
            for path in pending.get(name, ()):
                answers[(root, path)] = True
        return frozenset(path for path in paths if answers[(root, path)])

    return ignored


def _query(root: Path, names: list[str]) -> set[str]:
    """The `names` (relative to `root`) git lists as ignored, one process for all of them.

    A path git refuses to answer about (one inside a submodule) is left out and the rest asked again, so it
    costs only itself.
    """
    remaining = list(names)
    while remaining:
        result = run_program(
            ["git", "check-ignore", "-z", "--stdin"],
            timeout=_TIMEOUT,
            cwd=root,
            stdin_text="".join(f"{name}\0" for name in remaining),
        )
        if result is None:
            return set()
        if result.returncode in _ANSWERED:
            return {name for name in result.stdout.split("\0") if name}
        refused = _REFUSED.search(result.stderr)
        if refused is None or refused.group(1) not in remaining:
            logger.warning("git check-ignore failed (%s): %s", result.returncode, result.stderr.strip())
            return set()
        remaining.remove(refused.group(1))
    return set()


def _resolved_inside_root(root: Path, path: Path) -> Path | None:
    """`path` with every link followed, relative to `root`; None when it leads outside `root`."""
    resolved_root = root.resolve()
    resolved = path.resolve()
    return resolved.relative_to(resolved_root) if resolved.is_relative_to(resolved_root) else None


def _relative_to_root(root: Path, path: Path) -> Path | None:
    """What to ask git about `path`: `path` relative to `root` as written or resolved, or, for a path reached
    through a linked folder, the outermost such link's own path (git aborts a batch on a path beyond a link,
    and a link the project's `.gitignore` lists hides everything behind it). None when `path` is outside `root`."""
    for base in (root, root.resolve()):
        if not path.is_relative_to(base):
            continue
        relative = path.relative_to(base)
        for folder in sorted((f for f in relative.parents if f != Path()), key=lambda f: len(f.parts)):
            if (base / folder).is_symlink():
                return folder
        return relative
    return None
