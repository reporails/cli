"""Step definitions for the notice a named file no agent loads gets about its content checks."""

from __future__ import annotations

from behave import given, then, when
from support import NO_DIAGNOSIS, DiagnoseReply, ServiceStandIn, handshake_body, run_ails, service_env


def _scored_reply(payload: dict) -> tuple[int, object]:
    """A 200 diagnosis that scores every file the request carries and the run."""
    per_file = [
        {"file": record["path"], "diagnostics": [], "stats": {"atoms": 3}, "display_score": 7.0}
        for record in payload.get("files", [])
    ]
    return 200, {"tier": "anonymous", "report": {"per_file": per_file, "quality": {"display_score": 7.0}}}


# A development checkout carries the model inside the package, so a home with no model still finds it. The
# run is made model-free by a `sitecustomize` that makes the model runtime import as absent: the content
# checks cannot run, as on a machine without the model.
_NO_RUNTIME = "import sys\nsys.modules['onnxruntime'] = None\nsys.modules['tokenizers'] = None\n"


def _notice_lines(context, name: str) -> list[str]:
    """The stderr lines that name the file and say it is not loaded by an agent."""
    return [line for line in context.result.stderr.splitlines() if name in line and "is not loaded by" in line]


@when('I run "ails check" without the model runtime on the file "{target}"')
def step_run_without_runtime(context, target):
    hook = context.tmpdir / "no-runtime"
    hook.mkdir()
    (hook / "sitecustomize.py").write_text(_NO_RUNTIME, encoding="utf-8")
    context.result = run_ails(
        context.project,
        "check",
        target,
        "--format",
        "json",
        "--offline",
        home=context.home,
        env={"PYTHONPATH": str(hook)},
    )


@then('the notice on "{name}" says it is checked on its own')
def step_notice_says_checked(context, name):
    lines = _notice_lines(context, name)
    assert len(lines) == 1, context.result.stderr
    assert "checked" in lines[0] and "on its own" in lines[0], lines[0]
    assert "did not run" not in lines[0], lines[0]


@then('the notice on "{name}" says its content checks did not run and never says checked')
def step_notice_says_did_not_run(context, name):
    lines = _notice_lines(context, name)
    assert len(lines) == 1, context.result.stderr
    assert "content checks did not run" in lines[0], lines[0]
    assert "checked" not in context.result.stderr, context.result.stderr


def _serve(context, diagnose: DiagnoseReply) -> None:
    server = ServiceStandIn((200, handshake_body("ok")), diagnose)
    context.service = server
    context.add_cleanup(server.shutdown)
    context.add_cleanup(server.server_close)


@given("a service that accepts the caller and returns a score for the run")
def step_service_scores(context):
    _serve(context, _scored_reply)


@given("a service that accepts the caller but fails the diagnosis")
def step_service_fails(context):
    _serve(context, NO_DIAGNOSIS)


@when('I run "ails check" online against the service on the file "{target}"')
def step_run_against_service(context, target):
    context.result = run_ails(
        context.project,
        "check",
        target,
        "--format",
        "json",
        home=context.home,
        env=service_env(context.service.url),
    )


@then('the notice on "{name}" says it is checked and scored')
def step_notice_says_scored(context, name):
    lines = _notice_lines(context, name)
    assert len(lines) == 1, context.result.stderr
    assert "checked and scored on its own" in lines[0], lines[0]


@then('the notice on "{name}" says it is checked without a score and never says scored')
def step_notice_says_unscored(context, name):
    lines = _notice_lines(context, name)
    assert len(lines) == 1, context.result.stderr
    assert "checked on its own, without a score or cross-file findings." in lines[0], lines[0]
    assert "scored" not in context.result.stderr, context.result.stderr
