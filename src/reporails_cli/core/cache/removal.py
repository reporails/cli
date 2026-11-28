"""One removal of stored cache files and folders.

A symbolic link is unlinked, never followed: its target stays and its size is not counted.
Several processes may use one cache folder, so an entry that vanishes is already gone, and an
entry that cannot be removed is reported by name and left, while the rest is still removed.
"""

from __future__ import annotations

import os
from pathlib import Path

from reporails_cli.core.platform.dto.cache import Removal


def _left_message(path: Path, error: OSError) -> str:
    return f"Could not remove {path}: {error.strerror or type(error).__name__}"


def remove_entry(path: Path) -> OSError | None:
    """Unlink one file or link; None when it is gone, the error that kept it otherwise."""
    try:
        path.unlink(missing_ok=True)
    except OSError as error:
        return error
    return None


def _size(path: Path) -> int:
    """The bytes a file holds; a link or an unreadable entry holds none."""
    try:
        return 0 if path.is_symlink() else path.lstat().st_size
    except OSError:
        return 0


def _remove_folder_entry(entry: Path) -> OSError | None:
    """Remove a subfolder once emptied, or unlink a link to one; None when it is gone."""
    if entry.is_symlink():
        return remove_entry(entry)
    try:
        entry.rmdir()
    except FileNotFoundError:
        return None
    except OSError as error:
        return error
    return None


def _remove_folder(folder: Path) -> tuple[int, list[str]]:
    """Remove a folder's files, links and subfolders bottom-up; the bytes freed and a message per entry left."""
    freed = 0
    left: list[str] = []
    for current, subfolders, files in os.walk(folder, topdown=False):
        base = Path(current)
        for name in files:
            size = _size(base / name)
            error = remove_entry(base / name)
            if error is None:
                freed += size
            else:
                left.append(_left_message(base / name, error))
        for name in subfolders:
            _note_folder(base / name, left)
    _note_folder(folder, left)
    return freed, left


def _note_folder(folder: Path, left: list[str]) -> None:
    """Remove a folder; when it stays, add a message unless an entry inside it already explains why."""
    error = _remove_folder_entry(folder)
    if error is None:
        return
    inside = f"Could not remove {str(folder / 'x').removesuffix('x')}"
    if any(message.startswith(inside) for message in left):
        return
    left.append(_left_message(folder, error))


def remove_stored(path: Path) -> Removal | None:
    """Remove a stored file, link or folder; None when nothing was there. An entry that stays is reported."""
    if not path.is_symlink() and not path.exists():
        return None
    if path.is_symlink() or not path.is_dir():
        size = _size(path)
        error = remove_entry(path)
        if error is None:
            return Removal(path, size, ())
        return Removal(path, 0, (_left_message(path, error),))
    freed, left = _remove_folder(path)
    return Removal(path, freed, tuple(left))
