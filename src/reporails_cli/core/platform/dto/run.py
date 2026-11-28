"""What a run reads from its machine: the environment variables it honours and the folders it keeps files in."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class RunEnvironment:
    """The environment values a run honours, each read once.

    The flags are true when the variable is set to anything but blank, 0, false, no or off. `encode_workers`,
    `ort_threads` and `daemon_idle_s` are None when the variable asks for no value: unset, blank or not a
    whole number, and for `daemon_idle_s` also 0 or less (idle shutdown off).
    """

    offline: bool  # AILS_OFFLINE: local checks only
    model_offline: bool  # AILS_MODEL_OFFLINE: the model is never downloaded
    model_url: str  # AILS_MODEL_URL: the model host override, "" when unset
    dev_mode: bool  # AILS_DEV_MODE: the run talks to a local server
    stage_timing: bool  # AILS_STAGE_TIMING: stage timing is on
    ascii_mode: bool  # AILS_ASCII: plain ASCII output marks
    encode_workers: int | None  # AILS_MAP_ENCODE_WORKERS: the encode thread-pool size
    ort_threads: int | None  # AILS_ORT_THREADS: intra-op threads of one model session
    daemon_idle_s: int | None  # AILS_DAEMON_IDLE_S: seconds the mapper daemon idles before it stops
    in_ci: bool  # CI, GITLAB_CI, JENKINS_URL, CIRCLECI or GITHUB_ACTIONS: running under a CI system
    in_github_actions: bool  # GITHUB_ACTIONS: running under GitHub Actions


@dataclass(frozen=True, slots=True)
class HomePaths:
    """The folders under the user's home that a run reads and writes, as the machine spells them."""

    user_home: Path
    reporails_home: Path  # ~/.reporails
    cache_dir: Path  # ~/.reporails/cache
    daemon_dir: Path  # ~/.reporails/daemon
    packages_dir: Path  # ~/.reporails/packages
    xray_log_dir: Path  # ~/.reporails/xray
    xray_pages_dir: Path  # ~/.reporails/xray-pages
    claude_plugins_dir: Path  # CLAUDE_CODE_PLUGIN_CACHE_DIR, else ~/.claude/plugins
    global_config_path: Path  # ~/.reporails/config.yml
    user_home_spellings: tuple[Path, ...]  # `user_home` as it resolves, then as written when that differs

    def anchors(self, root: Path) -> PathAnchors:
        """The anchors a path is named against: the project at `root` and this machine's home folder."""
        return PathAnchors(root, self.user_home_spellings)


@dataclass(frozen=True, slots=True)
class PathAnchors:
    """The two places a finding path is named against: the project root and the user's home folder.

    `homes` spells the home folder as it resolves, then as written when that differs (a Windows short
    `RUNNER~1` folder name, a symlinked home). It is resolved when the record is built, so reading it
    touches no file system.
    """

    root: Path
    homes: tuple[Path, ...]

    @property
    def home(self) -> Path:
        """The home folder, resolved where it can be."""
        return self.homes[0]
