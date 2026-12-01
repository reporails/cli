"""Step definitions for the per-run output properties (`properties.feature`).

Every step reads the real binary's output: the `ails check` stdout/exit code in text, JSON and
`github`, and the MCP server's `validate` payload over stdio. Nothing runs in-process.

A scenario runs against one of three legs, by its tag: `@api` (a recording proxy in front of the local
api: its replies are the real server's), `@standin` (the service stand-in answering one canned finding
per file the request carries), or neither (offline, no server). Both service legs record every request
the run sends, so a property can read what the content stage sent.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from pathlib import Path, PurePosixPath

from behave import given, then, when  # type: ignore[import-untyped]
from support import (
    FORMATS,
    LOCAL_API_URL,
    RULE_ID,
    ServiceRequest,
    ServiceStandIn,
    expected_files,
    finding_per_file,
    fixture_project,
    github_finding_keys,
    handshake_body,
    json_finding_keys,
    parse_expected_files,
    proxy_env,
    rule_ids_in,
    run_ails,
    run_all_formats,
    service_env,
    text_finding_rules,
    write_config,
)

from tests.content_trigger import CONTENT_QUERY_PROMPT, CONTENT_QUERY_RULE

_CLI_FORMATS = ("text", "json", "github")
_STRICT_ARGS = {"text": ["-v"], "json": ["--format", "json"], "github": ["--format", "github"]}


def _stats(context) -> dict[str, int]:
    return json.loads(context.formats["json"].stdout)["stats"]


# A file no agent loads, with exactly one trigger, which only the content-query rules report (`CONTENT_QUERY_RULE`).
_PROMPT = CONTENT_QUERY_PROMPT

# shape -> (the file written, relative to the project; what the command line names; the files the run must
# account for, written by hand in the `expected_checked.txt` line form: only the named file checked, never the
# project's own CLAUDE.md)
_SHAPES = {
    "a file no agent loads": ("prompts/review.md", "prompts/review.md", ["prompts/review.md"]),
    "a folder holding such a file": ("prompts/review.md", "prompts", ["prompts/review.md"]),
    "a standalone docs file": ("docs/guide.md", "docs/guide.md", ["docs/guide.md"]),
    "a file outside the project": ("../sibling/review.md", "../sibling/review.md", ["../sibling/review.md"]),
}


def _service(context) -> ServiceStandIn | None:
    """The service the scenario's runs talk to (started on first use, its address set as the run environment):
    a recording proxy to the local api for `@api`, the canned stand-in for `@standin`, none when offline."""
    if hasattr(context, "service"):
        return context.service
    tags = context.scenario.tags
    context.service = None
    if "api" in tags:
        context.service = ServiceStandIn((200, handshake_body("ok")), forward_to=LOCAL_API_URL)
        context.run_env = proxy_env(context.service.url)
    elif "standin" in tags:
        context.service = ServiceStandIn((200, handshake_body("ok")), finding_per_file)
        context.run_env = service_env(context.service.url)
    if context.service is not None:
        context.add_cleanup(context.service.shutdown)
        context.add_cleanup(context.service.server_close)
    return context.service


def _rooted(project: Path, expected: dict[str, str]) -> dict[Path, str]:
    """The expected files (path -> `not_evaluated` reason, empty when content-checked) rooted at the project."""
    return {(project / rel).resolve(): reason for rel, reason in expected.items()}


@given('the fixture project "{name}"')
def step_fixture(context, name):
    context.project = fixture_project(context.tmpdir, name)
    context.expected_files = _rooted(context.project, expected_files(name))


@given("a project where {shape} is named on the command line")
def step_named_shape(context, shape):
    context.project = fixture_project(context.tmpdir, "claude_only")
    file, target, expected = _SHAPES[shape]
    written = (context.project / file).resolve()
    written.parent.mkdir(parents=True, exist_ok=True)
    written.write_text(_PROMPT, encoding="utf-8")
    context.target = str(written) if shape == "a file outside the project" else target
    context.expected_files = _rooted(context.project, parse_expected_files(expected))


@given("a project config that cannot be read")
def step_unreadable_config(context):
    write_config(context.project, "disabled_rules: [unclosed\n")


@when("I disable every rule the run reports")
def step_disable_every_rule(context):
    _service(context)
    baseline = json.loads(
        run_ails(context.project, "check", "--format", "json", home=context.home, env=context.run_env).stdout
    )
    context.disabled = sorted(set(rule_ids_in(baseline["files"])))
    assert context.disabled, "the baseline run reported no rule, so nothing was disabled"
    write_config(context.project, "disabled_rules:\n" + "".join(f"  - {rule}\n" for rule in context.disabled))


@when("I run every output format")
def step_run_every_format(context):
    service = _service(context)
    context.formats = run_all_formats(
        context.project,
        home=context.home,
        env=context.run_env,
        target=getattr(context, "target", None),
        service=service,
    )
    for name in FORMATS:
        if service is not None and not [r for r in service.requests if r.run == name]:
            raise AssertionError(
                f"the {name} run never reached the service stand-in (no handshake, no diagnosis), "
                "so nothing it did was checked"
            )
    if "api" in context.scenario.tags:
        reached = (
            context.formats["mcp"].get("offline") is False
            and json.loads(context.formats["json"].stdout).get("offline") is False
        )
        assert reached, "the run did not reach the local api — the scenario would pass without it"


@then("text, JSON, GitHub and MCP carry one finding set")
def step_one_finding_set(context):
    runs = context.formats
    from_json = json_finding_keys(json.loads(runs["json"].stdout))
    assert from_json, "the run reported no finding, so the formats cannot be compared"
    assert json_finding_keys(runs["mcp"]) == from_json, "MCP and JSON carry different findings"
    assert github_finding_keys(runs["github"].stdout) == from_json, "github and JSON carry different findings"
    assert text_finding_rules(runs["text"].stdout) == sorted(rule for _, rule, *_ in from_json), (
        "text and JSON carry different findings"
    )


@then("the total equals m_probe plus client plus server in JSON and MCP")
def step_total_is_sum(context):
    for name, stats in (("json", _stats(context)), ("mcp", context.formats["mcp"]["stats"])):
        parts = stats["m_probe_count"] + stats["client_check_count"] + stats["server_diagnostic_count"]
        assert stats["total_findings"] == parts, (
            f"{name}: total {stats['total_findings']} != m_probe + client + server = {parts}"
        )
    assert _stats(context)["total_findings"] == context.formats["mcp"]["stats"]["total_findings"], (
        "JSON and MCP totals differ"
    )


@then("no output names a disabled rule")
def step_no_disabled_rule(context):
    runs, disabled = context.formats, set(context.disabled)
    named = {
        "json": set(rule_ids_in(json.loads(runs["json"].stdout))),
        "mcp": set(rule_ids_in(runs["mcp"])),
        "github": {rule for _, rule, *_ in github_finding_keys(runs["github"].stdout)},
        "text": set(RULE_ID.findall(runs["text"].stdout)),
    }
    leaked = {name: sorted(rules & disabled) for name, rules in named.items() if rules & disabled}
    assert not leaked, f"disabled rules still named: {leaked}"


@then("every command-line format exits as its findings say")
def step_exit_matches_findings(context):
    total = _stats(context)["total_findings"]
    expected_strict = 1 if total else 0
    for name in _CLI_FORMATS:
        plain = context.formats[name]
        assert plain.returncode == 0, f"{name}: a plain run exits 0, got {plain.returncode}\n{plain.stderr}"
        strict = run_ails(
            context.project, "check", *_STRICT_ARGS[name], "--strict", home=context.home, env=context.run_env
        )
        assert strict.returncode == expected_strict, (
            f"{name}: --strict over {total} findings exits {expected_strict}, got {strict.returncode}"
        )


@then("every command-line format exits 2 and reports no finding")
def step_unreadable_exits_two(context):
    for name in _CLI_FORMATS:
        result = context.formats[name]
        assert result.returncode == 2, f"{name}: an unreadable config exits 2, got {result.returncode}"
        assert not RULE_ID.search(result.stdout), f"{name}: an unreadable config still printed findings"


@then("MCP replies config_unreadable")
def step_mcp_config_unreadable(context):
    assert context.formats["mcp"].get("error") == "config_unreadable", f"got {context.formats['mcp'].get('error')!r}"


# ---------------------------------------------------------------------------
# The content stage and the service: what each run sent, and what the service's findings became
# ---------------------------------------------------------------------------


def _payload(context, name: str) -> dict:
    """The structured report of format ``name``: the JSON document, or the MCP payload (text and `github` carry no
    file list, so they read the JSON run's)."""
    return context.formats["mcp"] if name == "mcp" else json.loads(context.formats["json"].stdout)


def _unevaluated(payload: dict) -> dict[str, str]:
    """The files a report lists as not evaluated, each with its reason."""
    return {row["file"]: row.get("reason", "") for row in payload.get("not_evaluated", []) if row.get("kind") == "file"}


def _reported_files(payload: dict) -> set[str]:
    """Every instruction file the run reports: those with a finding or a score, and those it says it did not check."""
    return {*payload.get("files", {}), *payload.get("file_scores", {}), *_unevaluated(payload)}


def _sent(request: ServiceRequest) -> dict[str, int]:
    """The files a diagnose request carries, each with the number of atoms (the content stage's output) it sends."""
    body = request.payload
    atoms = Counter(atom["fi"] for atom in body["atoms"])
    return {record["path"]: atoms[index] for index, record in enumerate(body["files"])}


def _diagnoses(context, name: str) -> list[ServiceRequest]:
    service = context.service
    assert service is not None, "this scenario runs without a service, so no request can be read"
    return service.diagnoses(name)


def _names(path: str, named: Path) -> bool:
    """Whether a path the request or the report spells names the ``named`` file (relative spellings are rooted at
    the project or at the file's own folder, so the tail of the absolute path decides)."""
    spelled = PurePosixPath(path).as_posix()
    return named.as_posix() == spelled or named.as_posix().endswith("/" + spelled.lstrip("/"))


def _expected(context) -> dict[Path, str]:
    """The files the run must account for, each with the `not_evaluated` reason it must carry (empty when it must be
    content-checked), as the scenario's data lists them by hand (never read off a run)."""
    expected = context.expected_files
    assert expected, "the scenario lists no expected checked file"
    return expected


def _paths_naming(paths: Iterable[str], expected: Path) -> list[str]:
    return [path for path in paths if _names(path, expected)]


def _content_problems(context, name: str) -> list[str]:
    """What is wrong with format ``name``'s run: an expected file the content stage never sent, or a report that
    names a file nobody expected."""
    requests = _diagnoses(context, name)
    if not requests:
        return [f"{name}: the run sent no diagnose request, so no file had its content checked"]
    payload = _payload(context, name)
    sent, unevaluated = _sent(requests[0]), _unevaluated(payload)
    problems = []
    for expected, reason in _expected(context).items():
        with_atoms = [path for path in _paths_naming(sent, expected) if sent[path] > 0]
        listed = [unevaluated[path] for path in _paths_naming(unevaluated, expected)]
        if reason and listed != [reason]:
            problems.append(
                f"{name}: {expected.name} was expected not evaluated for {reason!r}, the report lists {listed}"
            )
        elif not reason and listed:
            problems.append(
                f"{name}: {expected.name} was expected to be content-checked but the report lists it as not evaluated "
                f"({listed})"
            )
        elif not reason and not with_atoms:
            problems.append(
                f"{name}: {expected.name} was expected to be content-checked but is not in the request with an atom "
                f"(request: {sorted(sent)})"
            )
    unexpected = [
        path for path in sorted(_reported_files(payload)) if not any(_names(path, e) for e in _expected(context))
    ]
    if unexpected:
        problems.append(f"{name}: the report names files that were not expected to be checked: {unexpected}")
    counted = sum(row["file_count"] for row in payload.get("surface_health", []))
    if counted > len(sent) + len(unevaluated):
        problems.append(
            f"{name}: surface_health counts {counted} files, the request carries {len(sent)} and "
            f"{len(unevaluated)} are not evaluated"
        )
    return problems


@then("every checked file had its content check run")
def step_content_checked(context):
    problems = [problem for name in FORMATS for problem in _content_problems(context, name)]
    assert not problems, "\n".join(problems)


def _request_problems(context, name: str) -> list[str]:
    """What is wrong with the one request format ``name``'s run sent: more or fewer than one, a file dropped, a file
    carried that was not expected (or that is expected not evaluated)."""
    requests = _diagnoses(context, name)
    if len(requests) != 1:
        return [f"{name}: expected one diagnose request, the run sent {len(requests)}"]
    sent = _sent(requests[0])
    dropped, extra = [], [path for path in sent if not any(_names(path, e) for e in _expected(context))]
    for expected, reason in _expected(context).items():
        in_request = _paths_naming(sent, expected)
        if reason:
            extra += in_request  # expected not evaluated, so the request must not carry it
        elif not in_request:
            dropped.append(expected.name)
    if dropped or extra:
        return [f"{name}: dropped from the request {sorted(dropped)}, extra in the request {sorted(extra)}"]
    return []


@then("the content check was one request carrying exactly the checked files")
def step_one_request(context):
    problems = [problem for name in FORMATS for problem in _request_problems(context, name)]
    assert not problems, "\n".join(problems)


def _service_findings(request: ServiceRequest) -> list[tuple[str, str, int]]:
    """(file, rule, line) of every finding the service answered the request with."""
    assert request.status == 200, f"the service answered the diagnosis with HTTP {request.status}: {request.reply}"
    report = request.reply["report"]  # type: ignore[index]
    return [
        (diagnostic.get("file", record["file"]), diagnostic["rule"], int(diagnostic["line"]))
        for record in report.get("per_file", [])
        for diagnostic in record.get("diagnostics", [])
    ]


def _missing_service_findings(context, name: str) -> list[str]:
    """The findings the service answered format ``name``'s run with that the output of that format does not show."""
    requests = _diagnoses(context, name)
    assert len(requests) == 1, f"{name}: expected one diagnose request, the run sent {len(requests)}"
    answered = _service_findings(requests[0])
    assert answered, f"{name}: the service reported no finding, so nothing could be compared"
    if name in ("json", "mcp"):
        shown = {key[:3] for key in json_finding_keys(_payload(context, name))}
        missing = sorted(set(answered) - shown)
    elif name == "github":
        shown = {key[:3] for key in github_finding_keys(context.formats["github"].stdout)}
        missing = sorted(set(answered) - shown)
    else:
        shown_rules = Counter(text_finding_rules(context.formats["text"].stdout))
        missing = sorted((Counter(rule for _, rule, _ in answered) - shown_rules).elements())
    return [f"{name}: the service's finding is missing from the output: {finding}" for finding in missing]


@then("the service's findings are in every output format")
def step_service_findings(context):
    problems = [problem for name in FORMATS for problem in _missing_service_findings(context, name)]
    assert not problems, "\n".join(problems)


def _content_finding_problems(context, name: str) -> list[str]:
    """What format ``name``'s output lacks of the content-query rules' own evidence: a `CONTENT_QUERY_RULE` finding
    on each expected file (the stand-in answers with another rule), and in the structured reports a client-check count
    that covers the files."""
    expected, payload = _expected(context), _payload(context, name)
    if name == "text":
        shown = text_finding_rules(context.formats["text"].stdout).count(CONTENT_QUERY_RULE)
        return (
            [f"text: {shown} {CONTENT_QUERY_RULE} findings for {len(expected)} files"] if shown < len(expected) else []
        )
    keys = github_finding_keys(context.formats["github"].stdout) if name == "github" else json_finding_keys(payload)
    on_files = [path for path, rule, *_ in keys if rule == CONTENT_QUERY_RULE]
    problems = [
        f"{name}: no {CONTENT_QUERY_RULE} finding on {path.name} (found on {on_files})"
        for path in expected
        if not _paths_naming(on_files, path)
    ]
    counted = payload["stats"]["client_check_count"] if name in ("json", "mcp") else len(expected)
    if counted < len(expected):
        problems.append(f"{name}: client_check_count {counted} is below the {len(expected)} files")
    return problems


@then("the content stage's own finding is on every checked file in every output format")
def step_content_stage_finding(context):
    problems = [problem for name in FORMATS for problem in _content_finding_problems(context, name)]
    assert not problems, "\n".join(problems)
