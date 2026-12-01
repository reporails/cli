"""The local x-ray page server: serves the bundled page and translates its requests into core calls.

Binds `127.0.0.1` only. Every request is refused before any core call unless its `Host`, `Origin` (a POST),
launch token and file path pass; the routes only translate between HTTP and the core.
"""

from __future__ import annotations

import logging
import mimetypes
import secrets
import shlex
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import NamedTuple, get_args

from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from reporails_cli.bundled import get_xray_path
from reporails_cli.core.discovery.walk import safe_resolve
from reporails_cli.core.eventbus.port import PayloadRefused
from reporails_cli.core.eventbus.session_lookup import known_session
from reporails_cli.core.heal.apply import heal_one, resolved_within
from reporails_cli.core.mapper.models import Models
from reporails_cli.core.pipeline.check_one import check_path, file_findings
from reporails_cli.core.pipeline.server_gate import server_gate
from reporails_cli.core.platform.adapters.daemon_socket import UnixDaemonSocket
from reporails_cli.core.platform.adapters.git_ignore import git_check_ignore
from reporails_cli.core.platform.adapters.http_get import http_get
from reporails_cli.core.platform.adapters.key_check import handshake
from reporails_cli.core.platform.adapters.project_environment import LocalProjectEnvironment
from reporails_cli.core.platform.adapters.server_lint import ServerLint
from reporails_cli.core.platform.config.run_context import RunContext
from reporails_cli.core.platform.contract.errors import ConfigUnreadableError
from reporails_cli.core.platform.contract.json_value import JsonObject
from reporails_cli.core.platform.dto.diagnostics import CREDENTIAL_NOT_SENT
from reporails_cli.core.platform.dto.pipeline import CheckRun, Refusal
from reporails_cli.core.platform.dto.xray import PickedSession, SessionPick, XrayCheck, XrayView
from reporails_cli.core.platform.dto.xray_sources import FindingTally, XrayPeek
from reporails_cli.core.platform.utils.utils import resolved_home
from reporails_cli.core.xray.pages import HOST, code_change_watch
from reporails_cli.core.xray.session import XraySession
from reporails_cli.core.xray.sessions import session_entries
from reporails_cli.core.xray.tally import tallies_by_file, tally_of
from reporails_cli.formatters.mcp_view import render_heal_receipt
from reporails_cli.interfaces.cli.xray_fields import (
    call_fields,
    context_fields,
    findings_fields,
    hook_output_fields,
    in_context_fields,
    text_fields,
)
from reporails_cli.interfaces.cli.xray_launch import RequestClock, mark_requests

TOKEN_HEADER = "x-xray-token"
TOKEN_PLACEHOLDER = "__XRAY_TOKEN__"
PAGE_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; frame-ancestors 'none'"
    ),
    "Cache-Control": "no-store",
}
NO_STORE = {"Cache-Control": "no-store"}
HOME_SKIPPED = "The project check was skipped: this is the home folder, not a project."
CHANGED_MESSAGE = "ails changed since this page started; run `ails xray` again to open a current page"
_PICKS: tuple[SessionPick, ...] = get_args(SessionPick)

logger = logging.getLogger(__name__)

# Browsers refuse a module script served under another type, and some platforms map `.js` to one.
mimetypes.add_type("text/javascript", ".js")


class _Launch(NamedTuple):
    """What identifies one launch: its request token, its id and the origin its pages are served from."""

    token: str
    launch: str
    origin: str


def _refused(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


class XrayServer:
    """One launch: the session it opened on and how it was chosen, the sessions read since, the launch token and id,
    and the one-at-a-time lock on slow core calls."""

    def __init__(
        self, root: Path, session_file: Path, *, picked: SessionPick, token: str, launch: str, port: int, models: Models
    ) -> None:
        self._root = root
        self._models = models
        self._opened = PickedSession(root, session_file, picked)
        self._sessions: dict[str, XraySession] = {}
        self._payloads: dict[str, tuple[XrayView, JsonObject]] = {}
        self._identity = _Launch(token, launch, f"http://{HOST}:{port}")
        self._findings: dict[str, FindingTally] = {}
        self._launch = XrayCheck("running", None)
        self._view_lock = threading.Lock()
        self._work_lock = threading.Lock()
        self._first_view_answered = threading.Event()
        self._code_changed = code_change_watch()

    def _wrong_token(self, request: Request) -> bool:
        sent = request.headers.get(TOKEN_HEADER, "")
        return not secrets.compare_digest(sent.encode(), self._identity.token.encode())

    async def _guard(self, request: Request) -> JSONResponse | None:
        """The refusal for a request that carries no valid token (or, for a POST, a foreign `Origin`) or that reaches
        a page whose installed code changed since it started, else None."""
        if request.method == "POST" and request.headers.get("origin") != self._identity.origin:
            return _refused(403, "foreign origin")
        if self._wrong_token(request):
            return _refused(403, "missing or wrong token")
        if await run_in_threadpool(self._code_changed):
            return JSONResponse({"error": CHANGED_MESSAGE, "changed": True}, status_code=409, headers=NO_STORE)
        return None

    async def _target(self, run: RunContext, request: Request) -> Path | JSONResponse:
        """The checked file of a POST body `{"path": ...}`, or the refusal."""
        refusal = await self._guard(request)
        if refusal is not None:
            return refusal
        try:
            body = await request.json()
        except ValueError:
            return _refused(400, "the body is not JSON")
        if not isinstance(body, dict) or set(body) != {"path"} or not isinstance(body["path"], str):
            return _refused(400, 'the body is {"path": "<file>"}')
        if not await run_in_threadpool(self._lists, run, body["path"]):
            return _refused(400, "not a file this page lists")
        target = safe_resolve(self._root / body["path"])
        if not resolved_within(target, self._root) or not target.is_file():
            return _refused(400, "the path is not a file inside the project")
        return target

    def _lists(self, run: RunContext, path: str) -> bool:
        """Whether a session this page has read lists `path`."""
        self._session_for(run, self._opened.transcript.stem)
        with self._view_lock:
            return any(session.acts_on(run, path) for session in self._sessions.values())

    async def page(self, _request: Request) -> Response:
        """The bundled page with the launch token in it."""
        html = (
            (get_xray_path() / "index.html")
            .read_text(encoding="utf-8")
            .replace(TOKEN_PLACEHOLDER, self._identity.token)
        )
        return Response(html, media_type="text/html", headers=PAGE_HEADERS)

    async def view(self, request: Request) -> Response:
        """The session view, `304` when its version is the one the page holds."""
        refusal = await self._guard(request)
        if refusal is not None:
            return refusal
        run = RunContext()
        chosen = await self._session_of(run, request)
        if isinstance(chosen, JSONResponse):
            return chosen
        session_id, session, picked = chosen
        view = await run_in_threadpool(self._build_view, run, session, picked)
        etag = f'"{session_id}:{view.version}"'
        answered = None if self._first_view_answered.is_set() else BackgroundTask(self._first_view_answered.set)
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag}, background=answered)
        payload = await run_in_threadpool(self._payload, session_id, view)
        return JSONResponse(payload, headers={"ETag": etag, **NO_STORE}, background=answered)

    def _build_view(self, run: RunContext, session: XraySession, picked: SessionPick) -> XrayView:
        """The session's view of what it has read; the session hands back the view it built last while nothing it reads
        changed, so a poll that finds nothing new holds the lock for the time of that check only."""
        with self._view_lock:
            session.refresh(run.now())
            return session.view(run, self._findings, self._launch, picked)

    def _payload(self, session_id: str, view: XrayView) -> JsonObject:
        """The JSON of `view`, kept with the view it was made from, so a view handed out again is not turned to JSON
        again."""
        held = self._payloads.get(session_id)
        if held is not None and held[0] is view:
            return held[1]
        payload = view.to_json()
        self._payloads[session_id] = (view, payload)
        return payload

    async def _session_of(
        self, run: RunContext, request: Request
    ) -> tuple[str, XraySession, SessionPick] | JSONResponse:
        """The session a request names with `?session=` (the launch session without it), and how it was chosen:
        `?pick=` when sent, else the launch pick for a request naming no session and `named` for one that does."""
        named_session = request.query_params.get("session")
        session_id = named_session or self._opened.transcript.stem
        picked: SessionPick = "named" if named_session else self._opened.picked
        sent = request.query_params.get("pick")
        if sent is not None:
            named = next((member for member in _PICKS if member == sent), None)
            if named is None:
                return _refused(400, f"pick is one of {', '.join(_PICKS)}")
            picked = named
        session = await run_in_threadpool(self._session_for, run, session_id)
        if session is None:
            return _refused(400, "not a session of this project")
        return session_id, session, picked

    def _session_for(self, run: RunContext, session_id: str) -> XraySession | None:
        """The session `session_id`, read on first use; None when it is not a session of the project."""
        with self._view_lock:
            held = self._sessions.get(session_id)
            if held is not None:
                return held
            if session_id == self._opened.transcript.stem:
                transcript: Path | None = self._opened.transcript
            else:
                transcript = known_session(run.home().user_home, self._root, session_id)
            if transcript is None:
                return None
            self._sessions[session_id] = XraySession(self._root, transcript)
            return self._sessions[session_id]

    async def sessions(self, request: Request) -> Response:
        """The project's recent sessions with the facts the switcher lists, and the session this request is on."""
        refusal = await self._guard(request)
        if refusal is not None:
            return refusal
        run = RunContext()
        chosen = await self._session_of(run, request)
        if isinstance(chosen, JSONResponse):
            return chosen
        entries = await run_in_threadpool(session_entries, run.home().user_home, self._root)
        return JSONResponse(
            {"session": chosen[0], "sessions": [entry.to_json() for entry in entries]}, headers=NO_STORE
        )

    async def launch(self, _request: Request) -> Response:
        """The id of this launch, to tell a live page from a record left behind, and whether ails changed since."""
        changed = await run_in_threadpool(self._code_changed)
        return JSONResponse({"launch": self._identity.launch, "changed": changed}, headers=NO_STORE)

    async def peek(self, request: Request) -> Response:
        """The text of one listed file."""
        refusal = await self._guard(request)
        if refusal is not None:
            return refusal
        path = request.query_params.get("path")
        if path is None:
            return _refused(400, "the query is ?path=<file>")
        run = RunContext()
        chosen = await self._session_of(run, request)
        if isinstance(chosen, JSONResponse):
            return chosen
        found = await run_in_threadpool(self._peek, run, chosen[1], path)
        if found is None:
            return _refused(400, "not a file this page lists")
        return JSONResponse(
            {
                "path": path,
                "text": found.text,
                "truncated": found.truncated,
                "frontmatter": found.frontmatter,
                "body": found.body,
            },
            headers=NO_STORE,
        )

    def _peek(self, run: RunContext, session: XraySession, path: str) -> XrayPeek | None:
        with self._view_lock:
            return session.peek(run, path)

    async def _text_route(self, request: Request, route: _TextRoute) -> Response:
        """Guard the request, read `?<query>=` and reply `{"id", ...}` with the fields the lookup finds."""
        refusal = await self._guard(request)
        if refusal is not None:
            return refusal
        chosen = await self._session_of(RunContext(), request)
        if isinstance(chosen, JSONResponse):
            return chosen
        key = request.query_params.get(route.query)
        if key is None:
            return _refused(400, route.hint)
        try:
            fields = await run_in_threadpool(self._locked, route.lookup, chosen[1], key)
        except PayloadRefused as err:
            return _refused(400, err.reason)
        if fields is None:
            return _refused(400, route.unknown)
        return JSONResponse({"id": key, **fields}, headers=NO_STORE)

    def _locked(
        self, lookup: Callable[[XraySession, str], JsonObject | None], session: XraySession, key: str
    ) -> JsonObject | None:
        with self._view_lock:
            return lookup(session, key)

    async def brief(self, request: Request) -> Response:
        """The brief one listed subagent was given."""
        return await self._text_route(
            request,
            _TextRoute(
                "subagent",
                "the query is ?subagent=<id>",
                text_fields(XraySession.brief),
                "not a subagent this page lists",
            ),
        )

    async def output(self, request: Request) -> Response:
        """The text one listed subagent handed back."""
        return await self._text_route(
            request,
            _TextRoute(
                "subagent",
                "the query is ?subagent=<id>",
                text_fields(XraySession.output),
                "no output was recorded for that subagent",
            ),
        )

    async def context_text(self, request: Request) -> Response:
        """The recorded text of one own-context item: `?agent=<node id, empty for main>&item=<key>`."""
        agent = request.query_params.get("agent", "")
        return await self._text_route(
            request,
            _TextRoute(
                "item",
                "the query is ?agent=<node id>&item=<key>",
                lambda session, item: context_fields(session, agent, item),
                "no recorded request holds that item for that agent",
            ),
        )

    async def in_context(self, request: Request) -> Response:
        """What an agent's context held at a moment: `?agent=<node id, empty for main>&at=<seconds>`."""
        agent = request.query_params.get("agent", "")
        return await self._text_route(
            request,
            _TextRoute(
                "at",
                "the query is ?agent=<node id>&at=<seconds>",
                lambda session, at: in_context_fields(session, agent, at),
                "no reply of that agent holds a context at that moment",
            ),
        )

    async def prompt(self, request: Request) -> Response:
        """The text of one typed prompt of the session."""
        return await self._text_route(
            request,
            _TextRoute(
                "id", "the query is ?id=<prompt id>", text_fields(XraySession.prompt), "not a prompt this page lists"
            ),
        )

    async def summary(self, request: Request) -> Response:
        """The summary text of one compaction of the session."""
        return await self._text_route(
            request,
            _TextRoute(
                "id",
                "the query is ?id=<summary id>",
                text_fields(XraySession.summary),
                "not a compaction summary this page lists",
            ),
        )

    async def call(self, request: Request) -> Response:
        """One call of the session: its tool, command, input and result excerpt."""
        return await self._text_route(
            request, _TextRoute("id", "the query is ?id=<call id>", call_fields, "not a call this page lists")
        )

    async def hook_output(self, request: Request) -> Response:
        """The text one hook firing of the session left in the transcript."""
        return await self._text_route(
            request,
            _TextRoute(
                "id",
                "the query is ?id=<firing id>",
                hook_output_fields,
                "not a firing this page lists",
            ),
        )

    async def first_prompt(self, request: Request) -> Response:
        """The text of the first typed prompt of a session, read when asked for and never kept."""
        return await self._text_route(
            request,
            _TextRoute(
                "session",
                "the query is ?session=<id>",
                text_fields(lambda session, _key: session.first_prompt()),
                "the session has no typed prompt",
            ),
        )

    async def check(self, request: Request) -> Response:
        """Check one file and reply with its findings."""
        run = RunContext(git_check_ignore())
        target = await self._target(run, request)
        if isinstance(target, JSONResponse):
            return target
        return await run_in_threadpool(self._check, run, target)

    def _check_path(self, path: str, run: RunContext) -> CheckRun | Refusal:
        return check_path(
            path,
            self._root,
            lint=ServerLint(run.tier(), run.credential()),
            run=run,
            fetch=http_get,
            daemon=UnixDaemonSocket(),
            models=self._models,
        )

    def _check(self, run: RunContext, target: Path) -> JSONResponse:
        with self._work_lock:
            checked = self._check_path(str(target), run)
            if isinstance(checked, Refusal):
                return _refused(400, checked.text)
            if checked.funnel_error is not None and checked.funnel_error.error == CREDENTIAL_NOT_SENT:
                return _refused(400, checked.funnel_error.message)
            found = file_findings(checked.result.findings, target, run.home().anchors(checked.scope.scan_root))
            key = self._key(target)
            with self._view_lock:
                self._findings[key] = tally_of(found)
            return JSONResponse(
                {
                    "path": str(target),
                    "findings": len(found),
                    "lines": findings_fields(run, found),
                    "fix_command": f"ails check {shlex.quote(key)} --heal",
                }
            )

    def launch_after_first_view(self) -> None:
        """Start the launch check once the page's first `/view` has been answered, so the first view never shares
        the processor with the check."""
        self._first_view_answered.wait()
        self.launch_check()

    def launch_check(self) -> None:
        """Check the whole project once and hold the tally of every file it covers; any failure lands as refused."""
        with self._work_lock:
            outcome, tallies = self._launch_outcome()
            with self._view_lock:
                self._findings.update(tallies)
                self._launch = outcome

    def _launch_outcome(self) -> tuple[XrayCheck, dict[str, FindingTally]]:
        """The launch check's state and the tally of every file it covers; a failed check is refused with its text,
        and neither the home folder nor a folder holding it is checked as a project."""
        run = RunContext(git_check_ignore())
        if resolved_home(run.home().user_home_spellings).is_relative_to(self._root):
            return XrayCheck("refused", HOME_SKIPPED), {}
        try:
            refusal = server_gate(
                run.environment(),
                "xray",
                partial(handshake, tier=run.tier(), credential=run.credential(), fetch=http_get),
            )
            if refusal is not None:
                return XrayCheck("refused", refusal.text), {}
            checked = self._check_path(str(self._root), run)
            if isinstance(checked, Refusal):
                return XrayCheck("refused", checked.text), {}
            return XrayCheck("done", None), tallies_by_file(checked, run.home().anchors(checked.scope.scan_root))
        except Exception as err:  # pylint: disable=broad-exception-caught  # thread boundary: any failure lands as refused
            logger.warning("the launch check failed: %s", err)
            return XrayCheck("refused", str(err)), {}

    async def heal(self, request: Request) -> Response:
        """Heal one file and reply with the receipt."""
        run = RunContext(git_check_ignore())
        target = await self._target(run, request)
        if isinstance(target, JSONResponse):
            return target
        return await run_in_threadpool(self._heal, run, target)

    def _heal(self, run: RunContext, target: Path) -> JSONResponse:
        with self._work_lock:
            outcome = heal_one(
                str(target),
                self._root,
                lint=ServerLint(run.tier(), run.credential()),
                environment_for=LocalProjectEnvironment,
                run=run,
                fetch=http_get,
                daemon=UnixDaemonSocket(),
                models=self._models,
            )
            with self._view_lock:
                self._findings.pop(self._key(target), None)
            if outcome.written is None:
                receipt = [outcome.withheld]
            else:
                written = outcome.written
                text = render_heal_receipt(written.fixes, written.decisions, written.put_back, outcome.scan_root)
                receipt = text.split("\n")
            return JSONResponse({"path": str(target), "receipt": receipt})

    def _key(self, target: Path) -> str:
        return target.relative_to(safe_resolve(self._root)).as_posix()


@dataclass(frozen=True)
class _TextRoute:
    """A route that replies with a text found by id: the query key it reads, the refusal for a missing key, what finds
    the text and the refusal for an id it does not know."""

    query: str
    hint: str
    lookup: Callable[[XraySession, str], JsonObject | None]
    unknown: str


def build_app(
    root: Path,
    session_file: Path,
    *,
    picked: SessionPick,
    token: str,
    launch: str,
    port: int,
    requests: RequestClock,
) -> Starlette:
    """The page server, opening on `session_file` chosen as `picked`: the fixed routes behind the host, origin,
    token and path guards, each request marked on `requests`."""
    server = XrayServer(
        safe_resolve(root), session_file, picked=picked, token=token, launch=launch, port=port, models=Models(http_get)
    )
    page = get_xray_path()

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        threading.Thread(target=server.launch_after_first_view, daemon=True).start()
        yield

    return Starlette(
        lifespan=lifespan,
        exception_handlers={ConfigUnreadableError: lambda _request, exc: _refused(422, str(exc))},
        routes=[
            Route("/", server.page, methods=["GET"]),
            Route("/view", server.view, methods=["GET"]),
            Route("/peek", server.peek, methods=["GET"]),
            Route("/brief", server.brief, methods=["GET"]),
            Route("/output", server.output, methods=["GET"]),
            Route("/context-text", server.context_text, methods=["GET"]),
            Route("/context", server.in_context, methods=["GET"]),
            Route("/prompt", server.prompt, methods=["GET"]),
            Route("/summary", server.summary, methods=["GET"]),
            Route("/call", server.call, methods=["GET"]),
            Route("/hook-output", server.hook_output, methods=["GET"]),
            Route("/sessions", server.sessions, methods=["GET"]),
            Route("/first-prompt", server.first_prompt, methods=["GET"]),
            Route("/launch", server.launch, methods=["GET"]),
            Route("/check", server.check, methods=["POST"]),
            Route("/heal", server.heal, methods=["POST"]),
            Mount("/static", StaticFiles(directory=page)),
        ],
        middleware=[
            Middleware(TrustedHostMiddleware, allowed_hosts=[HOST]),
            Middleware(mark_requests, requests=requests),
        ],
    )
