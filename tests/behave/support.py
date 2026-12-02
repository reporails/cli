"""Shared behave support — build a real project on disk and drive the real `ails` CLI.

Every behavioral feature builds a tmp project (a git repo with instruction files)
and shells out to the actual `ails` console script the user/harness invokes. These
helpers are the single foundation so each feature's steps stay thin and consistent.

The top of the test pyramid: nothing here runs the CLI in-process (no `CliRunner`) —
every assertion is against the real binary's stdout / exit code / persisted state.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Iterator, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import NamedTuple
from urllib.parse import unquote

import msgpack

from reporails_cli.core.mapper.daemon import pid_path, socket_path
from reporails_cli.core.platform.config.run_context import RunContext
from tests.suite_env import suite_env

# The real console script (`[project.scripts] ails = …:app`), installed in the
# venv `uv run behave` runs in. None when not installed — a step asserts on it so
# a missing binary fails loudly, never passes vacuously.
AILS_BIN = shutil.which("ails")

# The MCP server console script (`reporails-mcp`); the property scenarios drive `validate` over stdio.
MCP_BIN = shutil.which("reporails-mcp")

FIXTURE_PROJECTS = Path(__file__).resolve().parents[1] / "fixtures" / "projects"
EXPECTED_CHECKED = "expected_checked.txt"

# The local dev stack the api-backed scenarios run against; never a hosted address.
LOCAL_API_URL = os.environ.get("AILS_LOCAL_API_URL", "http://localhost:8001")
# `AILS_OFFLINE` is cleared so these runs reach the server the suite default keeps them off.
LOCAL_API_ENV = {"AILS_SERVER_URL": LOCAL_API_URL, "AILS_DEV_MODE": "true", "AILS_TIER": "pro", "AILS_OFFLINE": ""}


def _encode_budget() -> dict[str, str]:
    """The encode-pool size a parallel run grants each `ails` (`BEHAVE_ENCODE_WORKERS`, set by the parallel runner).

    `suite_env` strips every ambient `AILS_*` key, so the budget travels under a name of its own.
    """
    workers = os.environ.get("BEHAVE_ENCODE_WORKERS")
    return {"AILS_MAP_ENCODE_WORKERS": workers} if workers else {}


def scenario_home(tmpdir: Path, real_models: Path) -> Path:
    """A home of the scenario's own, so the developer's sign-in and config never reach the binary.

    The downloaded model set is shared into it when the machine has one, so no scenario downloads.
    """
    home = tmpdir / "home"
    models = home / ".reporails" / "cache" / "models"
    models.parent.mkdir(parents=True, exist_ok=True)
    if real_models.is_dir():
        with contextlib.suppress(OSError):  # no symlink privilege (Windows): the run works offline without the model
            models.symlink_to(real_models, target_is_directory=True)
    return home


def stop_xray_pages(home: Path) -> None:
    """Kill every x-ray page process the scenario's own home records, so no server outlives its scenario."""
    for record in (home / ".reporails" / "xray-pages").glob("*.json"):
        with contextlib.suppress(OSError, ValueError, KeyError):
            os.kill(
                int(json.loads(record.read_text(encoding="utf-8"))["pid"]), getattr(signal, "SIGKILL", signal.SIGTERM)
            )  # Windows has no SIGKILL; SIGTERM ends the process there


def daemon_started(home: Path) -> bool:
    """True when a mapper daemon left its pid or socket file under the scenario's own home."""
    run = RunContext()
    real = run.home().reporails_home
    daemon_dir = run.home().daemon_dir
    return any(
        (home / ".reporails" / p.relative_to(real)).exists() for p in (pid_path(daemon_dir), socket_path(daemon_dir))
    )


def build_project(root: Path) -> Path:
    """Create a real git project under ``root`` and return its path.

    A git repo so `ails check` does not emit the `Not a git repository` governance
    finding as noise; steps layer the instruction files (a `CLAUDE.md`) on top.
    """
    project = root / "project"
    project.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=project, check=True)
    subprocess.run(["git", "config", "user.email", "behave@ails"], cwd=project, check=True)
    subprocess.run(["git", "config", "user.name", "behave"], cwd=project, check=True)
    return project


def write_claude(project: Path, content: str) -> Path:
    """Write ``content`` to ``project/CLAUDE.md`` (the instruction file under test)."""
    target = project / "CLAUDE.md"
    target.write_text(content, encoding="utf-8")
    return target


def run_ails(
    project: Path, *args: str, home: Path, timeout: int = 120, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """Run ``ails <args>`` with ``project`` as cwd; return the CompletedProcess.

    Runs from the project dir with no target so `ails` scans the whole project —
    the way a user invokes it in their repo. Forces a wide, color-free render so
    literal token assertions are not split by ANSI styling or column wrapping.
    Does NOT assert on the return code — a scenario testing `--strict` needs the
    non-zero exit, so the exit-code assertion belongs in the step. `env` adds to the
    environment the binary runs in. `home` is the scenario's own home: `HOME` and `USERPROFILE` always point there.
    No ambient `AILS_*` setting reaches the binary: it starts from `suite_env`.
    """
    assert AILS_BIN is not None, "`ails` console script not on PATH (run via `uv run behave`)"
    run_env = {
        **suite_env(os.environ),
        **_encode_budget(),
        "HOME": str(home),
        "USERPROFILE": str(home),
        "COLUMNS": "200",
        "NO_COLOR": "1",
        **(env or {}),
    }
    return subprocess.run(
        [str(AILS_BIN), *args],
        cwd=str(project),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout,
        env=run_env,
    )


def document(result: subprocess.CompletedProcess[str]) -> dict:
    """Parse the whole `--format json` envelope (files map, surface_health, level, …)."""
    return json.loads(result.stdout)


def findings(result: subprocess.CompletedProcess[str]) -> list[dict]:
    """Flatten every per-file finding from a `--format json` result into one list."""
    return [f for record in document(result).get("files", {}).values() for f in record.get("findings", [])]


# ---------------------------------------------------------------------------
# Property helpers — one run through every output format, read back as finding sets
# ---------------------------------------------------------------------------

FORMATS = ("text", "json", "github", "mcp")
RULE_ID = re.compile(r"\b[A-Z]+:[A-Z]:\d{4}\b")
_GITHUB_ANNOTATION = re.compile(r"^::(?P<level>error|warning|notice) (?P<props>.*?)::(?P<message>.*)$")


def fixture_project(root: Path, name: str) -> Path:
    """A real git project holding a copy of the shared fixture ``name`` (`tests/fixtures/projects/<name>`)."""
    source = FIXTURE_PROJECTS / name
    assert source.is_dir(), f"no fixture project {name!r} under {FIXTURE_PROJECTS}"
    project = build_project(root)
    shutil.copytree(source, project, dirs_exist_ok=True, ignore=shutil.ignore_patterns(EXPECTED_CHECKED))
    return project


def parse_expected_files(lines: Iterable[str]) -> dict[str, str]:
    """Each project-relative path the run must account for, with its expected outcome: ``""`` when it is
    content-checked, else the `not_evaluated` reason the run must list it with. A line is ``path`` (checked)
    or ``path reason`` (not evaluated, for that reason)."""
    expected: dict[str, str] = {}
    for line in lines:
        path, _, reason = line.strip().partition(" ")
        expected[path] = reason.strip()
    return expected


def expected_files(name: str) -> dict[str, str]:
    """The files the fixture ``name`` holds that a run must account for, as written by hand in its
    `expected_checked.txt` (never computed from a run): see `parse_expected_files` for the line form."""
    listed = (FIXTURE_PROJECTS / name / EXPECTED_CHECKED).read_text(encoding="utf-8").splitlines()
    expected = parse_expected_files(line for line in listed if line.strip())
    assert expected, f"fixture {name!r} lists no expected file"
    return expected


def write_config(project: Path, text: str) -> Path:
    """Write ``text`` as the project's `.ails/config.yml` — the persisted config a user edits."""
    target = project / ".ails" / "config.yml"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


def local_api_answers() -> bool:
    """True when the local dev api answers `/health` with 200; a closed port or any other status is False."""
    try:
        with urllib.request.urlopen(f"{LOCAL_API_URL}/health", timeout=3) as response:
            return bool(response.status == 200)
    except (urllib.error.URLError, OSError, ValueError):
        return False


# The api repository the suite starts the local dev api from when nothing answers (`api_start` serves :8001 only).
_API_STATE = Path(tempfile.gettempdir()) / "ails-behave-local-api.json"
# Where the api checkout's `api_start` task writes the pid of the server it backgrounds.
_API_PID_FILE = Path("/tmp/reporails-api.pid")
_API_START_WAIT_S = 60
_API_STOP_WAIT_S = 15


def api_repo() -> Path | None:
    """The api repository beside this checkout (or `AILS_API_REPO`), or None when there is none to start."""
    root = Path(__file__).resolve().parents[2]
    given = os.environ.get("AILS_API_REPO")
    candidates = [Path(given)] if given else [root.parent / "api", root.parent.parent / "api"]
    return next((c for c in candidates if (c / "pyproject.toml").is_file()), None)


def _process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _process_identity(pid: int) -> str | None:
    """The start time `ps` reports for ``pid`` (what tells a process apart from a later one reusing its pid), or None
    when no such process exists."""
    try:
        out = subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.strip() or None


def _descendants(pid: int) -> list[int]:
    """Every process below ``pid`` in the process tree (the server the api start command runs under it)."""
    try:
        out = subprocess.run(["ps", "-A", "-o", "pid=,ppid="], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    children: dict[int, list[int]] = {}
    for line in out.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0].isdigit() and fields[1].isdigit():
            children.setdefault(int(fields[1]), []).append(int(fields[0]))
    found: list[int] = []
    queue = list(children.get(pid, []))
    while queue:
        child = queue.pop()
        found.append(child)
        queue.extend(children.get(child, []))
    return found


def _is_recorded_process(record: dict) -> bool:
    """True when the api process the suite recorded is still running as that same process."""
    identity = _process_identity(record["pid"])
    return identity is not None and identity == record["identity"]


def _stop_process_tree(pid: int) -> None:
    """Send SIGTERM to ``pid`` and every process below it, then SIGKILL whatever is still running after the wait."""
    tree = [pid, *_descendants(pid)]
    for member in tree:
        with contextlib.suppress(OSError):
            os.kill(member, signal.SIGTERM)
    deadline = time.monotonic() + _API_STOP_WAIT_S
    while time.monotonic() < deadline and any(_process_alive(member) for member in tree):
        time.sleep(0.2)
    for member in tree:
        if _process_alive(member):
            with contextlib.suppress(OSError):
                os.kill(member, signal.SIGKILL)


@contextlib.contextmanager
def _api_users() -> Iterator[dict]:
    """The record of the api this suite launched, held under a lock: `{"api": {"pid", "identity"} | None,
    "pids": [...], "failed": bool}`.

    `api` is the process the suite's own start launched; nothing else is ever stopped. `pids` are the live behave
    processes using it, so a parallel run stops it once, after its last user. `failed` marks a start that did not
    answer in time, so no other process of the run starts it again.

    Every read drops the pids of dead processes, forgets a recorded api that is no longer running as the process
    recorded (dead, or its pid now held by another process), and clears `failed` once no live process uses the
    record. A run killed before its release leaves its api recorded with no live user; the next run's release stops
    it when it is still that same process.
    """
    import fcntl

    with open(f"{_API_STATE}.lock", "a+", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            loaded = json.loads(_API_STATE.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            loaded = {}
        record = loaded.get("api")
        state = {
            "api": record if isinstance(record, dict) and _is_recorded_process(record) else None,
            "pids": [pid for pid in loaded.get("pids", []) if _process_alive(pid)],
            "failed": bool(loaded.get("failed")),
        }
        if not state["pids"]:
            state["failed"] = False
        yield state
        _API_STATE.write_text(json.dumps(state), encoding="utf-8")


def _poe(api: Path, task: str) -> None:
    subprocess.run(
        ["uv", "run", "--directory", str(api), "poe", task], capture_output=True, text=True, timeout=180, check=False
    )


def _launch_api(api: Path) -> dict | None:
    """Run the api checkout's start task and return the process it launched (`{"pid", "identity"}`), read from the
    pid file that task writes; None when the task wrote no fresh pid file or the process is already gone."""
    launched_at = time.time()
    _poe(api, "api_start")
    try:
        if _API_PID_FILE.stat().st_mtime < launched_at - 1:
            return None  # a pid file left by an earlier start, not this one
        pid = int(_API_PID_FILE.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    identity = _process_identity(pid)
    return {"pid": pid, "identity": identity} if identity is not None else None


def acquire_local_api() -> bool:
    """True when the local dev api answers for this process: it already did, or the suite started it from the api
    repository (and waited on `/health`). Never starts one without that repository, off POSIX or for another
    address, and never twice in one run: once a start has not answered in time, every later call returns False."""
    if os.name != "posix" or not LOCAL_API_URL.rstrip("/").endswith(":8001"):
        return local_api_answers()
    with _api_users() as state:
        if state["failed"]:
            return False
        if not local_api_answers():
            api = api_repo()
            if api is None:
                return False
            if state["api"] is None:  # an api this suite launched and still running is waited on, never relaunched
                state["api"] = _launch_api(api)
            deadline = time.monotonic() + _API_START_WAIT_S
            while time.monotonic() < deadline and not local_api_answers():
                time.sleep(1)
            if not local_api_answers():
                # This process stays a user of what it launched, so its release stops it.
                state["failed"] = True
                state["pids"] = [*state["pids"], os.getpid()]
                return False
        state["pids"] = [*state["pids"], os.getpid()]
        return True


def release_local_api() -> None:
    """Stop the api process the suite launched once this process was its last user. Only that recorded process (and
    the processes below it) is stopped, and only while it is still that process; an api started any other way is
    never stopped."""
    if os.name != "posix":
        return
    with _api_users() as state:
        state["pids"] = [pid for pid in state["pids"] if pid != os.getpid()]
        if not state["pids"] and state["api"] is not None:
            _stop_process_tree(state["api"]["pid"])
            state["api"] = None


def rule_ids_in(node: object) -> Iterator[str]:
    """Every string found under a ``rule`` key anywhere in a JSON-shaped payload."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "rule" and isinstance(value, str):
                yield value
            else:
                yield from rule_ids_in(value)
    elif isinstance(node, list):
        for item in node:
            yield from rule_ids_in(item)


async def _mcp_validate(project: Path, env: dict[str, str], arguments: dict | None = None) -> dict:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    assert MCP_BIN is not None, "`reporails-mcp` console script not on PATH (run via `uv run behave`)"
    params = StdioServerParameters(command=str(MCP_BIN), env=env, cwd=str(project))
    # behave replaces `sys.stderr` with an object that has no file descriptor, which the child process needs.
    with open(os.devnull, "w", encoding="utf-8") as server_log:
        async with stdio_client(params, errlog=server_log) as (read, write), ClientSession(read, write) as session:
            await session.initialize()
            reply = await session.call_tool("validate", arguments or {"path": str(project), "full": True})
    assert not reply.is_error, f"MCP validate errored: {reply.content}"
    return json.loads(reply.content[0].text)


def run_mcp_validate(
    project: Path, *, home: Path, env: dict[str, str] | None = None, arguments: dict | None = None
) -> dict:
    """The full `validate` payload the MCP server returns for ``project`` (or for the tool ``arguments`` given) —
    same environment rules as `run_ails`."""
    run_env = {
        **suite_env(os.environ),
        **_encode_budget(),
        "HOME": str(home),
        "USERPROFILE": str(home),
        "NO_COLOR": "1",
        **(env or {}),
    }
    return asyncio.run(asyncio.wait_for(_mcp_validate(project, run_env, arguments), timeout=180))


def run_all_formats(
    project: Path,
    *,
    home: Path,
    env: dict[str, str] | None = None,
    strict: bool = False,
    target: str | None = None,
    service: ServiceStandIn | None = None,
) -> dict:
    """One run per output format over ``project``: ``{"text"|"json"|"github": CompletedProcess, "mcp": payload}``.

    With a ``target`` each run names it the way a user does (`ails check <target>`, MCP `validate` `targets`).
    With a ``service`` stand-in, each request it receives is labelled with the format whose run sent it.
    """
    extra = ["--strict"] if strict else []
    named = [target] if target else []
    mcp_arguments = {"path": str(project), "full": True, **({"targets": [target]} if target else {})}

    def labelled(label: str) -> None:
        if service is not None:
            service.run = label

    runs: dict = {}
    for label, args in (("text", ["-v"]), ("json", ["--format", "json"]), ("github", ["--format", "github"])):
        labelled(label)
        runs[label] = run_ails(project, "check", *named, *args, *extra, home=home, env=env)
    labelled("mcp")
    runs["mcp"] = run_mcp_validate(project, home=home, env=env, arguments=mcp_arguments)
    labelled("")
    return runs


# ---------------------------------------------------------------------------
# The service stand-in — one small http server plays the diagnostics service for every scenario
# ---------------------------------------------------------------------------

# The one rule and message of the finding the stand-in's diagnosis reports for each file it carries.
STAND_IN_RULE = "CORE:C:0042"
STAND_IN_MESSAGE = "Stand-in server finding: this line comes from the test service, not from the product."

# The path the cli posts its diagnose request to: the server's namespace, or the dev server's in dev mode.
_DIAGNOSE_PATHS = ("/v1/diagnose", "/diagnose")


def decode_diagnose_body(body: bytes) -> dict:
    """A diagnose request body decoded the way the cli encodes it: a version byte, then msgpack."""
    decoded = msgpack.unpackb(body[1:], raw=False)
    assert isinstance(decoded, dict), f"the diagnose body decodes to {type(decoded).__name__}, not an object"
    return decoded


class ServiceRequest(NamedTuple):
    """One request the stand-in received: what was asked, with which surface header, the raw body, the run (the
    output format a property scenario was running) that sent it, and the status and body it was answered with."""

    method: str
    path: str
    surface: str | None
    body: bytes
    run: str
    status: int
    reply: object

    @property
    def payload(self) -> dict:
        """The diagnose request body, decoded."""
        assert self.method == "POST" and self.path in _DIAGNOSE_PATHS, f"{self.method} {self.path} carries no payload"
        return decode_diagnose_body(self.body)


def handshake_body(verdict: str, reason: str | None = None, message: str | None = None) -> dict[str, object]:
    """The handshake reply for ``verdict`` (`ok` or `refused`) in the shape the cli reads."""
    return {
        "verdict": verdict,
        "reason": reason,
        "message": message,
        "tier": "anonymous",
        "limit": 60,
        "remaining": 0 if verdict == "refused" else 59,
        "reset_in": 720,
        "file_limit": 100,
        "files_remaining": 100,
        "minimum_version": "0.6.2",
        "latest_version": None,
    }


def finding_per_file(payload: dict) -> tuple[int, object]:
    """A 200 diagnosis in the shape the cli reads (`report.per_file[].diagnostics[]`): one server finding for each
    file the request carries, named by the same path the request names it by."""
    paths = [record["path"] for record in payload.get("files", [])]
    return 200, {
        "tier": "anonymous",
        "report": {
            "per_file": [
                {
                    "file": path,
                    "diagnostics": [
                        {
                            "file": path,
                            "line": 1,
                            "severity": "warning",
                            "rule": STAND_IN_RULE,
                            "message": STAND_IN_MESSAGE,
                            "fix": "Nothing to fix: the finding is the test service's.",
                        }
                    ],
                }
                for path in paths
            ]
        },
    }


NO_DIAGNOSIS: tuple[int, object] = (500, {"error": "stand_in", "message": "no diagnosis from the stand-in"})

# A fixed (status, body) answer, or a function of the decoded request body.
DiagnoseReply = tuple[int, object] | Callable[[dict], tuple[int, object]]


class _ServiceHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def _answer(self, status: int, body: object) -> None:
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _reply(self, service: ServiceStandIn, method: str, body: bytes) -> tuple[int, object]:
        if method == "GET" and self.path == "/v1/handshake":
            return service.handshake
        if method == "POST" and self.path in _DIAGNOSE_PATHS:
            if service.forward_to is not None:
                return service.forward(self.path, body, self.headers)
            reply = service.diagnose
            return reply(decode_diagnose_body(body)) if callable(reply) else reply
        return 404, {"error": "not_found"}

    def _route(self, method: str) -> None:
        service: ServiceStandIn = self.server  # type: ignore[assignment]
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        status, reply = self._reply(service, method, body)
        surface = self.headers.get("X-Reporails-Surface")
        service.requests.append(ServiceRequest(method, self.path, surface, body, service.run, status, reply))
        self._answer(status, reply)

    def do_GET(self) -> None:
        self._route("GET")

    def do_POST(self) -> None:
        self._route("POST")


class ServiceStandIn(ThreadingHTTPServer):
    """The service stand-in on an ephemeral port: answers the handshake and the diagnosis as the scenario says
    and records every request it is asked, with the reply it gave.

    With `forward_to` (the local api's address) it is a recording proxy instead: each diagnose request goes to
    that api unchanged and the api's own reply comes back."""

    def __init__(
        self, handshake: tuple[int, object], diagnose: DiagnoseReply = NO_DIAGNOSIS, *, forward_to: str | None = None
    ) -> None:
        super().__init__(("127.0.0.1", 0), _ServiceHandler)
        self.handshake = handshake
        self.diagnose = diagnose
        self.forward_to = forward_to
        self.requests: list[ServiceRequest] = []
        self.run = ""  # the label a request is recorded under
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def forward(self, path: str, body: bytes, headers: Mapping[str, str]) -> tuple[int, object]:
        """The api's own answer to the request: its status and its json body."""
        keep = {k: v for k, v in headers.items() if k.lower() in {"content-type", "x-tier", "user-agent"}}
        request = urllib.request.Request(f"{self.forward_to}{path}", data=body, headers=keep, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read() or b"null")

    def asked(self, *paths: str, run: str | None = None) -> list[ServiceRequest]:
        """The requests for any of ``paths`` (those of run ``run`` only when given), in the order they arrived."""
        return [r for r in self.requests if r.path in paths and (run is None or r.run == run)]

    def diagnoses(self, run: str | None = None) -> list[ServiceRequest]:
        """The diagnose requests (of run ``run`` only when given), in the order they arrived."""
        return self.asked(*_DIAGNOSE_PATHS, run=run)


def service_env(url: str) -> dict[str, str]:
    """The environment that points a run at the service at ``url``: offline mode off, the stand-in as the server."""
    return {"AILS_SERVER_URL": url, "AILS_OFFLINE": ""}


def proxy_env(url: str) -> dict[str, str]:
    """The environment that points a run at a recording proxy at ``url``, in front of the local api: the same
    dev-mode run an `@api` scenario makes, with the proxy as the server."""
    return {**LOCAL_API_ENV, "AILS_SERVER_URL": url}


# The workflow command a finding of each severity is annotated with.
_ANNOTATION_LEVEL = {"error": "error", "warning": "warning", "info": "notice"}


def json_finding_keys(payload: dict) -> list[tuple[str, str, int, str]]:
    """(file, rule, line, annotation level) of every per-file finding in a json / MCP payload, sorted."""
    return sorted(
        (path, f["rule"], int(f.get("line", 0)), _ANNOTATION_LEVEL[f["severity"]])
        for path, record in payload.get("files", {}).items()
        for f in record.get("findings", [])
    )


def github_finding_keys(stdout: str) -> list[tuple[str, str, int, str]]:
    """(file, rule, line, level) of every `--format github` annotation that names a file, sorted."""
    keys: list[tuple[str, str, int, str]] = []
    for raw in stdout.splitlines():
        match = _GITHUB_ANNOTATION.match(raw)
        if match is None:
            continue
        props = dict(part.split("=", 1) for part in match["props"].split(",") if "=" in part)
        if "file" not in props:
            continue  # a run-level notice (the server could not be reached), not a finding
        title = unquote(props.get("title", ""))
        assert title.startswith("[") and title.endswith("]"), f"github annotation title is not a [rule]: {raw}"
        keys.append((unquote(props["file"]), title[1:-1], int(props.get("line", 0)), match["level"]))
    return sorted(keys)


def text_finding_rules(stdout: str) -> list[str]:
    """The rule id of every finding line in a `check -v` text report, sorted.

    A finding line sits inside a file's box (`│ …`) and ends with its rule id.
    """
    return sorted(
        match["rule"]
        for raw in stdout.splitlines()
        if (match := re.match(r"^\s*│\s+.*\s(?P<rule>[A-Z]+:[A-Z]:\d{4})\s*$", raw))
    )


# ---------------------------------------------------------------------------
# One headless Chrome per behave process, shared by every x-ray page script
# ---------------------------------------------------------------------------


def start_shared_chrome() -> tuple[subprocess.Popen[bytes], Path, str] | None:
    """Start one headless Chrome on a free port; return (process, profile dir, CDP url), None without Chrome."""
    import socket as _socket
    import tempfile
    import time

    chrome = shutil.which(os.environ.get("CHROME_BIN", "google-chrome")) or shutil.which("chromium")
    if chrome is None:
        return None
    with _socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    profile = Path(tempfile.mkdtemp(prefix="ails-behave-chrome-"))
    process = subprocess.Popen(
        [
            chrome,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            f"--remote-debugging-port={port}",
            f"--user-data-dir={profile}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/json/version", timeout=1):
                return process, profile, url
        except (urllib.error.URLError, OSError):
            time.sleep(0.05)
    process.kill()
    shutil.rmtree(profile, ignore_errors=True)
    return None
