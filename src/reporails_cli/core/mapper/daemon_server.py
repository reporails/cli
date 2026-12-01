"""Mapper daemon serving loop: keeps the models loaded and answers map requests.

Serves map requests on the socket named by `daemon.socket_path`. The embedding model stays in
memory between invocations, eliminating the 5-10s model load time on subsequent runs.
One daemon serves all projects on the machine.
Protocol: JSON-line over Unix domain socket (one JSON object per line).
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from reporails_cli.core.mapper.daemon import code_identity, remove_runtime_files, remove_socket, socket_path, write_pid
from reporails_cli.core.mapper.models import Models
from reporails_cli.core.mapper.pipeline import map_ruleset
from reporails_cli.core.mapper.serialize import ruleset_map_json
from reporails_cli.core.platform.contract.http_get import HttpGet
from reporails_cli.core.platform.contract.json_value import JsonObject, as_str, str_list
from reporails_cli.core.platform.dto.ports import DaemonTransport
from reporails_cli.core.platform.observability.log_levels import configure_logging
from reporails_cli.core.platform.observability.stage_timer import get_stage_timer

if TYPE_CHECKING:
    from reporails_cli.core.platform.config.run_context import RunContext

logger = logging.getLogger(__name__)


def _init_daemon_process(run: RunContext) -> None:
    """Initialize daemon process: logging, PID file, ML noise suppression."""
    configure_logging(stage_timing=run.environment().stage_timing)
    # Drop any wall-clock backstop inherited from the forking `ails check` parent:
    # fork() clears the interval timer but the SIGALRM disposition carries over.
    if sys.platform != "win32":  # no SIGALRM/setitimer on Windows
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
    write_pid(run.home().daemon_dir, os.getpid())

    os.environ["TOKENIZERS_PARALLELISM"] = "false"


def _start_model_warmup(fetch: HttpGet, run: RunContext) -> tuple[Models, threading.Event]:
    """Start model warmup in a background thread. Returns (models, warmup_done)."""
    models = Models(fetch)
    warmup_done = threading.Event()

    def _warmup() -> None:
        try:
            models.warmup(run)
        except Exception:  # pylint: disable=broad-exception-caught  # the background warmup thread must not crash
            logger.warning("daemon warmup failed", exc_info=True)
        finally:
            warmup_done.set()

    threading.Thread(target=_warmup, name="mapper-warmup", daemon=True).start()
    return models, warmup_done


def run_daemon(transport: DaemonTransport, fetch: HttpGet, run: RunContext, new_run: Callable[[], RunContext]) -> None:
    """Main daemon loop: warm models in the background, serve requests on `transport`.

    The socket is bound as soon as the warmup thread has started, so requests are accepted
    while the models are still loading.
    ``map_ruleset`` requests block on ``warmup_done`` before dispatching;
    ``ping`` and ``shutdown`` are answered immediately regardless.

    The daemon-wide values (socket, idle timeout, stage timing) come from `run`; each ``map_ruleset``
    request maps with a run of its own from `new_run`, so a setting changed after the daemon started
    reaches the next request.

    Lifecycle: runs until explicit shutdown command, SIGTERM/SIGINT, or the
    idle timeout (the run's daemon idle setting, 30 min unless `AILS_DAEMON_IDLE_S` names another; 0 disables).
    Returns at once on Windows.
    """
    if sys.platform == "win32":
        return

    _init_daemon_process(run)
    models, warmup_done = _start_model_warmup(fetch, run)

    def _handle(request: JsonObject, send: Callable[[JsonObject], None]) -> JsonObject:
        # Stream a per-element progress frame to the client mid-map.
        def _send_progress(msg: str) -> None:
            send({"type": "progress", "msg": msg})

        with get_stage_timer().run(f"daemon {as_str(request.get('cmd', ''))}", enabled=run.environment().stage_timing):
            return _dispatch(request, models, new_run, warmup_done, _send_progress)

    daemon_dir = run.home().daemon_dir
    remove_socket(daemon_dir)
    try:
        transport.serve(socket_path(daemon_dir), _handle, idle_timeout=run.environment().daemon_idle_s)
    finally:
        remove_runtime_files(daemon_dir)
        models.unload()  # release resident models before the daemon process exits


def _dispatch(
    request: JsonObject,
    models: Models,
    new_run: Callable[[], RunContext],
    warmup_done: threading.Event,
    progress: Callable[[str], None] | None = None,
) -> JsonObject:
    """Dispatch a request to the appropriate handler.

    ``progress`` (map_ruleset only) streams per-element progress lines back to
    the client before the result line; ping/shutdown stay single-response.
    """
    cmd = request.get("cmd", "")

    if cmd == "ping":
        return {"ok": True, "pid": os.getpid(), "warm": warmup_done.is_set(), "code": code_identity()}

    if cmd == "shutdown":
        os.kill(os.getpid(), signal.SIGTERM)
        return {"ok": True}

    if cmd == "map_ruleset":
        warmup_done.wait(timeout=120)
        return _handle_map_ruleset(request, models, new_run, progress)

    return {"ok": False, "error": f"unknown command: {cmd}"}


def _handle_map_ruleset(
    request: JsonObject,
    models: Models,
    new_run: Callable[[], RunContext],
    progress: Callable[[str], None] | None = None,
) -> JsonObject:
    """Handle map_ruleset request — build RulesetMap from paths with a run built for this request.

    ``progress`` streams per-element mapping messages back to the client, so the
    daemon path shows the same per-harness-element counter as the in-process path.
    """
    paths = [Path(p) for p in str_list(request.get("paths"))]
    root = Path(as_str(request["root"])) if "root" in request else None
    segmentation = as_str(request["segmentation"])

    try:
        run = new_run()
        ruleset_map = map_ruleset(
            run,
            paths,
            models=models,
            root=root,
            cache_dir=run.home().cache_dir,
            segmentation=segmentation,
            progress=progress,
        )
        return {"ok": True, "ruleset_map": ruleset_map_json(ruleset_map), "code": code_identity()}
    except Exception as e:  # pylint: disable=broad-exception-caught  # the daemon answers with an error dict, never crashes
        logger.warning("daemon map_ruleset failed", exc_info=True)
        return {"ok": False, "error": str(e)}
