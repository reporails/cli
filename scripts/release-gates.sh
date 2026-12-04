#!/usr/bin/env bash
# Release gates — run every check CI's QA legs run on the committed HEAD, then
# record the commit they passed on. The pre-push hook lets `main` and
# version-branch pushes through only for that recorded commit.
#
# Legs:
#   retry        the last failure's own items first, alone (only when a last-failure record
#                exists and its commit is an ancestor of HEAD)
# then two concurrent lanes; a failing leg stops the other lane:
#   lane 1       static (lint, pylint, arch, types host + win32, markers, rule lint, registry,
#                CI parity), then release (scripts/pre-release-check.sh: version, changelog,
#                wheel and first-run checks)
#   lane 2       model-free (CI's condition: tracked files only, empty HOME, no bundled model —
#                unit, integration incl. slow, behave, smoke), then model-backed (the
#                model-backed CI job, in this checkout, which has the model)
# Each lane's output goes to <git-common-dir>/release-gates/lane-N.log and is printed when the
# lane ends.
#
# A failing leg writes <git-common-dir>/release-gates/last-failure; the next run
# re-runs just those items before the full run. The run needs a memory cap of 4 GB or more
# and takes under 15 minutes; the unit-suite worker count comes from pytest-xdist
# (`-n auto`, or PYTEST_XDIST_AUTO_NUM_WORKERS), the model-backed worker count from
# GATE_MODEL_WORKERS (default 1: each worker loads the model, about 1.6 GB).
#
# Usage: uv run poe release_gates

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
ROOT="$PWD"

if [ -n "$(git status --porcelain)" ]; then
  echo "release-gates: the working tree has uncommitted changes; commit or stash them first." >&2
  exit 1
fi

sha=$(git rev-parse HEAD)
COMMON=$(cd "$(git rev-parse --git-common-dir)" && pwd)
STATE="$COMMON/release-gates"
LAST="$STATE/last-failure"
WT="$STATE/worktree"
GHOME="$STATE/home"
mkdir -p "$STATE"

unset VIRTUAL_ENV
# `uv run` under the scratch HOME loses uv's cache and its managed Pythons: pin both first.
export UV_CACHE_DIR="${UV_CACHE_DIR:-$(uv cache dir)}"
export UV_PYTHON_INSTALL_DIR="${UV_PYTHON_INSTALL_DIR:-$(uv python dir)}"

TIMES=()
FAIL_LEG=""
FAIL_STEP=""
RUN=""
RETRY_LEG=""

# must CMD... — run a step; on failure remember it and fail the leg.
must() { "$@" || { FAIL_STEP="$*"; return 1; }; }

table() {
  echo
  echo "leg                 seconds  result"
  local row
  for row in "${TIMES[@]}"; do
    IFS='|' read -r name secs result <<<"$row"
    printf '%-18s %8s  %s\n' "$name" "$secs" "$result"
  done
  echo "total              $SECONDS"
}

# --- model-free tree (CI's condition) -------------------------------------------------------------

prepare_free_tree() {
  if [ ! -e "$WT/.git" ]; then
    git worktree prune
    git worktree add --detach --force "$WT" "$sha" >/dev/null
  fi
  git -C "$WT" checkout --detach --force "$sha" >/dev/null 2>&1
  git -C "$WT" clean -fdxq -e .venv -e .pytest_cache -e tmp/behave-junit
  rm -rf "$GHOME"
  mkdir -p "$GHOME"
  # CI has no git identity of its own either; a commit-making test must not lean on the developer's.
  must in_free uv sync --locked --quiet
}

# in_free CMD... — run CMD in the model-free tree under the scratch HOME.
in_free() {
  (cd "$WT" && env HOME="$GHOME" USERPROFILE="$GHOME" XDG_CONFIG_HOME="$GHOME/.config" \
    GIT_CONFIG_GLOBAL=/dev/null "$@")
}

# --- legs -----------------------------------------------------------------------------------------

leg_static() {
  must uv run poe lint || return 1
  must uv run poe pylint_struct || return 1
  must uv run poe arch || return 1
  must uv run poe type || return 1
  must uv run mypy --platform=win32 --cache-dir=.mypy_cache_win32 src/ || return 1
  must uv run poe test_markers || return 1
  must uv run poe test_lint || return 1
  must uv run python scripts/validate_registry.py || return 1
  must uv run python scripts/check_gate_parity.py || return 1
}

leg_release() {
  must bash scripts/pre-release-check.sh
}

leg_model_free() {
  prepare_free_tree || return 1
  must in_free uv run poe test_unit || return 1
  # The integration run is one serial process and the behave suite runs its own worker
  # processes; they share no files, so they overlap instead of queueing.
  local int_log behave_rc=0 int_rc=0 int_pid
  int_log=$(mktemp)
  in_free uv run poe test_integration_all >"$int_log" 2>&1 &
  int_pid=$!
  in_free uv run poe test_behave || behave_rc=$?
  wait "$int_pid" || int_rc=$?
  cat "$int_log"
  rm -f "$int_log"
  [ "$int_rc" -eq 0 ] || { FAIL_STEP="uv run poe test_integration_all"; return 1; }
  [ "$behave_rc" -eq 0 ] || { FAIL_STEP="uv run poe test_behave"; return 1; }
  must in_free uv run poe test_smoke || return 1
}

# require_model — refuse when the checkout holds no complete model set: without it every requires_model
# test skips and the leg would pass vacuously. The check is the one CI's model-backed job runs.
require_model() {
  local models=src/reporails_cli/bundled/models
  uv run python -c "import sys; from pathlib import Path; from reporails_cli.core.mapper.model_manifest import models_present; sys.exit(0 if models_present(Path(sys.argv[1])) else 1)" "$models" && return 0
  echo "release-gates: the model-backed leg needs the model, and $models holds no complete model set." >&2
  echo "  Link your model folder there, or run: uv run poe fetch_bundled_model" >&2
  return 1
}

# Each worker loads the model (about 1.6 GB) while the other lane runs, so the default is one.
leg_model_backed() {
  must require_model || return 1
  must uv run pytest tests/unit tests/integration -m "requires_model and not slow" \
    -n "${GATE_MODEL_WORKERS:-1}" -q
}

# --- failure record and retry ---------------------------------------------------------------------

# begin_leg NAME — start a leg's own result directory: the junit report its pytest runs write (the xunit1
# family carries each test's file, which failing_items turns back into a node id; a leg stops at its first
# failing step, so the last report written is the failing step's) and the start time that tells this run's
# behave reports from older ones.
begin_leg() {
  RUN="$STATE/run-$1"
  rm -rf "$RUN"
  mkdir -p "$RUN"
  : >"$RUN/start"
  export PYTEST_ADDOPTS="-o junit_family=xunit1 --junitxml=$RUN/pytest.xml"
}

# failing_items TREE RUN — the pytest node ids that failed in this leg's own junit reports under RUN, and
# the behave feature files that failed in reports TREE wrote since RUN/start.
failing_items() {
  local tree="$1" run="$2"
  python3 - "$tree" "$run" "$ROOT/scripts" <<'PY'
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

tree, run = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, sys.argv[3])
from behave_parallel import read_cases

nodes = set()
for report in run.glob("*.xml"):
    try:
        root = ET.parse(report).getroot()
    except ET.ParseError:
        continue
    for case in root.iter("testcase"):
        file = case.get("file", "")
        if not file or (case.find("failure") is None and case.find("error") is None):
            continue
        module = file.removesuffix(".py").replace("/", ".")
        classname = case.get("classname", "")
        scopes = classname.removeprefix(module).strip(".").split(".") if classname.startswith(module) else []
        # xdist reports a grouped test as `name@group`; collection lists it as `name`. An `@` inside a
        # parametrize id sits before the closing `]`, so only a trailing `@...` with no `]` is the suffix.
        name = case.get("name", "")
        head, at, tail = name.rpartition("@")
        if at and "]" not in tail:
            name = head
        nodes.add("::".join([file, *[s for s in scopes if s], name]))
start = (run / "start").stat().st_mtime
fresh = [p for p in (tree / "tmp/behave-junit").glob("TESTS-*.xml") if p.stat().st_mtime >= start]
cases = read_cases(sorted(fresh))
features = {f"tests/behave/{stem}.feature" for (stem, _), (_, status) in cases.items() if status in ("failed", "error")}
print("\n".join(sorted(nodes | features)))
PY
}

# record_failure LEG RUN — record LEG's failure at HEAD: its failing step, the failing items of the run named
# RUN, and the items that run listed in RUN/unrun because it stopped before reaching them.
record_failure() {
  local leg="$1" run="$STATE/run-$2" tree="$ROOT"
  [ "$leg" = "model-free" ] && tree="$WT"
  {
    echo "sha $sha"
    echo "leg $leg"
    echo "step $FAIL_STEP"
    case "$leg" in
      model-free | model-backed)
        {
          failing_items "$tree" "$run"
          cat "$run/unrun" 2>/dev/null || true
        } | grep . | sort -u | sed 's/^/item /' || true
        ;;
    esac
  } >"$LAST.new"
  mv "$LAST.new" "$LAST"
}

# collected_ids TREE LEG FILE... — the node ids FILE... collect at HEAD under LEG's marker expression.
collected_ids() {
  local tree="$1" leg="$2" marks=()
  shift 2
  [ "$leg" = "model-backed" ] && marks=(-m "requires_model and not slow")
  if [ "$leg" = "model-free" ]; then
    in_free uv run pytest --collect-only -q -p no:cacheprovider --no-header ${marks[@]+"${marks[@]}"} "$@" 2>/dev/null || true
  else
    uv run pytest --collect-only -q -p no:cacheprovider --no-header ${marks[@]+"${marks[@]}"} "$@" 2>/dev/null || true
  fi
}

# retry_items TREE PREV LEG — recorded failing items that still exist and still collect at HEAD, plus test
# files changed since the record; an item that no longer collects (renamed, deselected) is dropped.
retry_items() {
  local tree="$1" prev="$2" leg="$3" item f cands py=() files=() collected
  cands=$(
    {
      grep '^item ' "$LAST" | sed 's/^item //' || true
      git diff --name-only "$prev" HEAD -- tests/ 2>/dev/null | grep -E '^tests/(unit|integration|smoke)/.*\.py$|^tests/behave/.*\.feature$' || true
    } | sort -u | while IFS= read -r item; do
      f="${item%%::*}"
      [ -f "$tree/$f" ] && echo "$item"
    done
  )
  [ -n "$cands" ] || return 0
  while IFS= read -r item; do
    case "$item" in
      *.feature) echo "$item" ;;
      *) py+=("$item") ;;
    esac
  done <<<"$cands"
  [ "${#py[@]}" -gt 0 ] || return 0
  mapfile -t files < <(printf '%s\n' "${py[@]%%::*}" | sort -u)
  collected=$(collected_ids "$tree" "$leg" "${files[@]}")
  for item in "${py[@]}"; do
    if awk -v it="$item" 'index($0, it) == 1 && (length($0) == length(it) || substr($0, length(it) + 1, 2) == "::") { found = 1 } END { exit !found }' <<<"$collected"; then
      echo "$item"
    else
      echo "retry: dropping $item; it does not collect at HEAD (${leg})." >&2
    fi
  done
}

leg_retry() {
  local prev leg step items tree py=() feat=() item
  prev=$(sed -n 's/^sha //p' "$LAST")
  leg=$(sed -n 's/^leg //p' "$LAST")
  step=$(sed -n 's/^step //p' "$LAST")
  RETRY_LEG="$leg"
  case "$leg" in
    static | release)
      echo "retry: re-running the failed step: $step"
      must bash -c "$step"
      return
      ;;
  esac
  tree="$ROOT"
  if [ "$leg" = "model-free" ]; then
    tree="$WT"
    prepare_free_tree || return 1
  fi
  items=$(retry_items "$tree" "$prev" "$leg")
  if [ -z "$items" ]; then
    echo "retry: nothing recorded still collects; going on to the full run."
    return 0
  fi
  while IFS= read -r item; do
    case "$item" in
      *.feature) feat+=("$item") ;;
      *) py+=("$item") ;;
    esac
  done <<<"$items"
  echo "retry ($leg): ${#py[@]} pytest item(s), ${#feat[@]} feature file(s)"
  if [ "${#py[@]}" -gt 0 ]; then
    # The features run only after the pytest items pass; until then they stay owed to the next retry.
    if [ "${#feat[@]}" -gt 0 ]; then
      printf '%s\n' "${feat[@]}" >"$RUN/unrun"
    fi
    if [ "$leg" = "model-free" ]; then
      must in_free uv run pytest "${py[@]}" -q -p no:cacheprovider --no-header || return 1
    else
      must uv run pytest "${py[@]}" -m "requires_model and not slow" -q -p no:cacheprovider --no-header || return 1
    fi
    rm -f "$RUN/unrun"
  fi
  if [ "${#feat[@]}" -gt 0 ]; then
    if [ "$leg" = "model-free" ]; then
      must in_free uv run python scripts/behave_parallel.py "${feat[@]}" || return 1
    else
      must uv run python scripts/behave_parallel.py "${feat[@]}" || return 1
    fi
  fi
}

# run_leg NAME FUNCTION — time one leg; on failure record it, print the table and stop.
run_leg() {
  local name="$1" fn="$2" start=$SECONDS
  echo
  echo "=== leg: $name ==="
  FAIL_STEP=""
  begin_leg "$name"
  if "$fn"; then
    TIMES+=("$name|$((SECONDS - start))|ok")
    return 0
  fi
  TIMES+=("$name|$((SECONDS - start))|FAILED")
  FAIL_LEG="$name"
  # A failing retry rewrites the record at HEAD with the retry's own failing items and the items it
  # never reached, so the next run re-runs what still fails or is still unproven instead of the old record.
  if [ "$name" = "retry" ]; then
    record_failure "$RETRY_LEG" retry
  else
    record_failure "$name" "$name"
  fi
  table
  echo "release-gates: leg '$name' failed at: ${FAIL_STEP:-unknown step}. Nothing recorded." >&2
  exit 1
}

# --- lanes ----------------------------------------------------------------------------------------

# lane NAME LEG... — run the legs one after another, rows to $STATE/NAME.rows, the failed step to $STATE/NAME.step.
lane() {
  local name="$1" leg start
  shift
  : >"$STATE/$name.rows"
  rm -f "$STATE/$name.step"
  for leg in "$@"; do
    start=$SECONDS
    echo
    echo "=== leg: $leg ==="
    FAIL_STEP=""
    begin_leg "$leg"
    if "leg_${leg//-/_}"; then
      echo "$leg|$((SECONDS - start))|ok" >>"$STATE/$name.rows"
    else
      echo "$leg|$((SECONDS - start))|FAILED" >>"$STATE/$name.rows"
      printf '%s\n' "$FAIL_STEP" >"$STATE/$name.step"
      return 1
    fi
  done
}

# stop_lane PID — end a lane's process group.
stop_lane() {
  kill -TERM -- "-$1" 2>/dev/null || return 0
  sleep 3
  kill -KILL -- "-$1" 2>/dev/null || true
}

# A failure record from another line (its commit is not an ancestor of HEAD) names no work of this one.
if [ -f "$LAST" ]; then
  recorded=$(sed -n 's/^sha //p' "$LAST")
  if [ -n "$recorded" ] && git merge-base --is-ancestor "$recorded" HEAD 2>/dev/null; then
    run_leg retry leg_retry
  else
    echo "release-gates: the last-failure record (${recorded:0:8}) belongs to another line, not an ancestor of HEAD; deleting it and going on."
    rm -f "$LAST"
  fi
fi

set -m # each lane is its own process group, so a failing lane can stop the other whole
( lane lane-1 static release ) >"$STATE/lane-1.log" 2>&1 &
pid1=$!
( lane lane-2 model-free model-backed ) >"$STATE/lane-2.log" 2>&1 &
pid2=$!
set +m

rc1="" rc2=""
while [ -z "$rc1" ] || [ -z "$rc2" ]; do
  if [ -z "$rc1" ] && ! kill -0 "$pid1" 2>/dev/null; then
    wait "$pid1" && rc1=0 || rc1=$?
    [ "$rc1" -ne 0 ] && [ -z "$rc2" ] && { stop_lane "$pid2"; wait "$pid2" 2>/dev/null || true; rc2=stopped; }
  fi
  if [ -z "$rc2" ] && ! kill -0 "$pid2" 2>/dev/null; then
    wait "$pid2" && rc2=0 || rc2=$?
    [ "$rc2" -ne 0 ] && [ -z "$rc1" ] && { stop_lane "$pid1"; wait "$pid1" 2>/dev/null || true; rc1=stopped; }
  fi
  sleep 2
done

for n in 1 2; do
  echo
  echo "=== lane $n output ($STATE/lane-$n.log) ==="
  cat "$STATE/lane-$n.log"
done
for n in 1 2; do
  while IFS= read -r row; do TIMES+=("$row"); done <"$STATE/lane-$n.rows"
done
for n in 1 2; do
  rc="rc$n"
  if [ "${!rc}" != 0 ] && [ "${!rc}" != stopped ]; then
    FAIL_LEG=$(awk -F'|' '$3=="FAILED"{print $1}' "$STATE/lane-$n.rows")
    FAIL_STEP=$(cat "$STATE/lane-$n.step" 2>/dev/null || true)
    record_failure "$FAIL_LEG" "$FAIL_LEG"
    table
    echo "release-gates: leg '$FAIL_LEG' failed at: ${FAIL_STEP:-unknown step}. The other lane was stopped; nothing recorded as passed." >&2
    exit 1
  fi
done

if [ "$(git rev-parse HEAD)" != "$sha" ] || [ -n "$(git status --porcelain)" ]; then
  echo "release-gates: HEAD or the working tree changed during the run; nothing recorded." >&2
  exit 1
fi

rm -f "$LAST"
table
echo "$sha" >"$COMMON/ails-release-gates-passed"
echo "Release gates passed on ${sha:0:8}; git push will go through."
