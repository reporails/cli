"""behave environment — per-scenario lifecycle for the behavioral demonstration tier.

Each scenario gets a fresh tmp directory (the synthetic project the steps populate
and the real `ails` binary scans) torn down after. No state leaks between scenarios
— the same isolation the pytest fixtures give the unit tier.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # `tests.suite_env`, shared with pytest

from support import (
    LOCAL_API_ENV,
    LOCAL_API_URL,
    acquire_local_api,
    daemon_started,
    release_local_api,
    run_ails,
    scenario_home,
    start_shared_chrome,
    stop_xray_pages,
)

from reporails_cli.core.mapper.model_manifest import get_models_path, models_present
from reporails_cli.core.platform.config.run_context import RunContext
from tests.suite_env import GIT_LOCATION_VARS

# Set at import, before any step runs `git`: a scenario's project is its own repository, never the
# one a git hook ran this suite for.
for _name in GIT_LOCATION_VARS:
    os.environ.pop(_name, None)

# Whether this process asked for the local api (once per run, so a start that failed is never tried again) and
# whether it holds it (answering, or started by the suite). Module state: a `context` attribute set inside a scenario
# hook goes out of scope with that scenario.
_API = {"asked": False, "held": False}


def before_all(context) -> None:
    # The pretty formatter holds the very sys.stdout object (formatter/base.py StreamOpener,
    # built before this hook), so reconfiguring it in place makes the report independent of the
    # console code page (a Windows cp1252 console cannot encode the feature text's arrows).
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")
    # The real model cache, read once with the real HOME, is shared into every scenario's own HOME.
    context.real_models = Path.home() / ".reporails" / "cache" / "models"
    context.api_skipped = []
    context.model_present = models_present(get_models_path(RunContext().home().cache_dir))
    context.model_skipped = []
    # One browser serves every x-ray page script of this process (each opens its own tab in it).
    context.chrome = None if os.environ.get("XRAY_CDP_URL") else start_shared_chrome()
    if context.chrome is not None:
        os.environ["XRAY_CDP_URL"] = context.chrome[2]


def before_scenario(context, scenario) -> None:
    if "api" in scenario.tags and not _API["asked"]:
        # The first api-backed scenario asks for the api: an answering one is used, a silent one is started
        # from the api repository when there is one. A run selecting no `@api` scenario never starts it, and a
        # start that did not answer is not tried again: every later api-backed scenario is skipped.
        _API["asked"] = True
        _API["held"] = acquire_local_api()
    if "api" in scenario.tags and not _API["held"]:
        context.api_skipped.append(scenario.name)
        scenario.skip(
            f"local api not answering at {LOCAL_API_URL} and not started by this run (not retried) — "
            "api-backed scenario NOT run"
        )
        return  # nothing is built for a skipped scenario, so nothing is left to tear down
    if "requires_model" in scenario.tags and not context.model_present:
        context.model_skipped.append(scenario.name)
        scenario.skip("the mapper model is not on disk — model-backed scenario NOT run")
        return
    run_anyway = os.environ.get("AILS_RUN_WINDOWS_UNVERIFIED")
    if "windows_unverified" in scenario.tags and sys.platform == "win32" and not run_anyway:
        scenario.skip("not yet verified on Windows: this scenario fails there and is tracked for a fix")
        return
    if "posix_only" in scenario.tags and sys.platform == "win32":
        scenario.skip("not run on Windows: its file names cannot hold these characters, so the case cannot arise there")
        return
    context.tmpdir = Path(tempfile.mkdtemp(prefix="ails-behave-"))
    context.home = scenario_home(context.tmpdir, context.real_models)
    context.project = None  # the steps build it (a git project with instruction files)
    context.result = None  # the last CompletedProcess from a real `ails` run
    # `@api` scenarios point the binary at the local api
    context.run_env = dict(LOCAL_API_ENV) if "api" in scenario.tags else None


def after_all(context) -> None:
    if _API["asked"]:
        # Stops only the api process the suite launched (also one whose start timed out), after its last user.
        release_local_api()
    if context.chrome is not None:
        process, profile, _ = context.chrome
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
        shutil.rmtree(profile, ignore_errors=True)
        os.environ.pop("XRAY_CDP_URL", None)
    if context.model_skipped:
        banner = "!" * 78
        print(
            f"\n{banner}\nLOUD SKIP: {len(context.model_skipped)} model-backed scenario(s) did NOT run — "
            f"the mapper model is not on disk.\n"
            f"Put the model in place, then re-run `uv run behave --tags=requires_model`.\n{banner}",
            file=sys.__stderr__,
        )
    if context.api_skipped:
        banner = "!" * 78
        print(
            f"\n{banner}\nLOUD SKIP: {len(context.api_skipped)} api-backed scenario(s) did NOT run — "
            f"the local api is not answering at {LOCAL_API_URL}.\n"
            f"Start it, then re-run `uv run behave --tags=api`.\n{banner}",
            file=sys.__stderr__,  # behave captures `sys.stderr`; a skip must reach the terminal
        )


def after_scenario(context, scenario) -> None:
    if scenario.status == "skipped":
        return  # skipped before any setup ran: there is no home or tmp project to tear down
    tmpdir = getattr(context, "tmpdir", None)
    if tmpdir is not None and tmpdir.exists():
        stop_xray_pages(context.home)  # a detached x-ray page the scenario started must not outlive it
    if tmpdir is not None and tmpdir.exists() and daemon_started(context.home):
        # A check starts a mapper daemon under the scenario's own home; stop it before the home goes.
        run_ails(tmpdir, "daemon", "stop", home=context.home, timeout=30)
    if tmpdir is not None and tmpdir.exists():
        shutil.rmtree(tmpdir, ignore_errors=True)
