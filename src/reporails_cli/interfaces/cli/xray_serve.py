"""Run the local x-ray page: bind a port, record the page, print its address and serve until idle or interrupted."""

from __future__ import annotations

import logging
import secrets
from pathlib import Path

import typer
import uvicorn

from reporails_cli.core.discovery.walk import safe_resolve
from reporails_cli.core.platform.adapters.programs import open_in_browser
from reporails_cli.core.platform.config.bootstrap import parse_idle_timeout_env
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.dto.xray import SessionPick
from reporails_cli.core.xray.pages import HOST, forget_page, register_page
from reporails_cli.interfaces.cli.xray_launch import RequestClock, bound_socket, run_until_idle, span
from reporails_cli.interfaces.cli.xray_line import xray_line
from reporails_cli.interfaces.cli.xray_server import build_app

# Seconds with no request after which a page stops: an open tab asks at least once a minute, a closed one never.
_DEFAULT_IDLE_S = 1800

logger = logging.getLogger(__name__)


def _record_page(run: RunContext, root: Path, port: int, launch: str) -> bool:
    """Record the page for later runs to reuse; False (with a warning) when the record cannot be written."""
    try:
        register_page(run.home().xray_pages_dir, safe_resolve(root), port, launch)
    except OSError as exc:
        logger.warning("the x-ray page will not be reused by a later `ails xray` or agent call: %s", exc)
        return False
    return True


def _stop_note(idle_s: int | None) -> str:
    """The words telling when an idle page stops, empty when it never does."""
    return "" if idle_s is None else f"; it stops after {span(idle_s)} with no request"


def serve(
    run: RunContext, root: Path, session_file: Path, picked: SessionPick, *, open_page: bool, launch: str | None
) -> None:
    """Serve the page opening on `session_file` until interrupted, or until no request has come for
    `AILS_XRAY_IDLE_S` seconds (30 minutes by default; 0 never stops); print its address and open it unless told
    not to. The project's page record names this process while it serves."""
    sock = bound_socket()
    port = sock.getsockname()[1]
    launch = launch or secrets.token_urlsafe(16)
    requests = RequestClock()
    app = build_app(
        root,
        session_file,
        picked=picked,
        token=secrets.token_urlsafe(32),
        launch=launch,
        port=port,
        requests=requests,
    )
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
    idle_s = parse_idle_timeout_env("AILS_XRAY_IDLE_S", _DEFAULT_IDLE_S)
    url = f"http://{HOST}:{port}/"
    recorded = _record_page(run, root, port, launch)
    try:
        typer.echo(f"{xray_line(session_file.stem, url, picked)}  (Ctrl-C to stop{_stop_note(idle_s)})")
        if open_page:
            open_in_browser(url)
        run_until_idle(server, sock, requests, idle_s)
    finally:
        if recorded:
            forget_page(run.home().xray_pages_dir, safe_resolve(root), launch)
