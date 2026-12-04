"""The environment the test suites run in, owned in one place for pytest and behave.

No ambient `AILS_*` setting and no CI marker reaches a test: a developer's sign-in, plan or
server address must never decide a result, and a run must never talk to a real server. The suite
defaults are the only `AILS_*` values left; a test that needs another sets its own.
"""

from __future__ import annotations

import os
from collections.abc import Mapping

CI_ENV_VARS = ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "CIRCLECI")  # mirrors running_in_ci

# Tests never download the model set, and never reach a hosted service: a closed local port
# fails fast, and a check asks the server nothing: it runs its offline path. A test of the server
# client or of the server's replies takes `server_reachable` to ask it. A mapper daemon a test starts
# exits after a minute idle, so a killed test run leaves none holding its model memory for half an hour.
SUITE_DEFAULTS = {
    "AILS_DAEMON_IDLE_S": "60",
    "AILS_OFFLINE": "1",
    "AILS_MODEL_OFFLINE": "1",
    "AILS_SERVER_URL": "http://127.0.0.1:9",
    "AILS_PLATFORM_URL": "http://127.0.0.1:9",
}


# The shared CLI console fixes its width from `COLUMNS` when it is built at import, before a test's
# `CliRunner(env={"COLUMNS": ...})` applies. An ambient width would wrap asserted output, so none is
# inherited and the runner's value is the only one the console sees.
# A git hook exports the repository it runs for; a test's `git init` or `git config` under it would
# write into that repository instead of the test's own project. No test inherits one.
GIT_LOCATION_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_PREFIX",
)
DROPPED_VARS = ("COLUMNS", *GIT_LOCATION_VARS)


def suite_env(base: Mapping[str, str], *, drop_ci: bool = True) -> dict[str, str]:
    """`base` without any `AILS_*` key (and without CI markers unless `drop_ci` is off), plus the suite defaults."""
    drop = ("AILS_",)
    kept = {
        k: v
        for k, v in base.items()
        if not k.upper().startswith(drop)
        and k.upper() not in DROPPED_VARS
        and not (drop_ci and k.upper() in CI_ENV_VARS)
    }
    return {**kept, **SUITE_DEFAULTS}


def apply_suite_env() -> None:
    """Replace this process's own environment with the suite environment, keeping the CI markers.

    The markers stay because they are how the test runner itself detects a CI run; each `ails` a
    test starts gets `suite_env`, which drops them.
    """
    applied = suite_env(os.environ, drop_ci=False)
    for name in set(os.environ) - set(applied):
        del os.environ[name]
    os.environ.update(applied)
