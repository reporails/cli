# Proof report

Each test is `proven` only with a recorded kill of a planted bug in the code it guards.

| tier | label | tests |
|---|---|---|
| behave | proven | 38 |
| behave | unproven | 19 |
| behave | unproven: not reached | 13 |
| behave | unproven: not run (capped) | 267 |
| integration | proven | 184 |
| integration | unproven | 119 |
| integration | unproven: not reached | 1 |
| integration | unproven: not run (capped) | 273 |
| unit | proven | 249 |
| unit | unproven | 9 |
| unit | unproven: not reached | 123 |
| unit | unproven: not run (capped) | 624 |

## Kill rate per module (sampled planted bugs)

Measured on the suite before unit tests were trimmed. Unit and integration: up to 10 sampled bugs per module. Behave: 2 of those bugs, at most 3 scenarios each, so its rate is a lower bound. `*` marks a rate measured without the bundled model, where model-needing tests and scenarios skip: a lower bound too.

| module | sites | unit | integration | behave |
|---|---|---|---|---|
| `core/classify/generic_type.py` | 30 | 10/10 | 6/10 | 2/2* |
| `core/classify/link_walker.py` | 35 | 5/9* | 4/9* | 1/2* |
| `core/discovery/agent_config.py` | 43 | 7/9 | 5/9 | 1/2* |
| `core/discovery/agent_discovery.py` | 167 | 4/10* | 3/10* | 1/2* |
| `core/discovery/agent_surfaces.py` | 44 | 4/10 | 3/10 | 0/2* |
| `core/discovery/agents.py` | 216 | 6/10* | 1/10* | 1/2* |
| `core/discovery/exclusions.py` | 50 | 5/10 | 4/10 | 0/2* |
| `core/discovery/features.py` | 88 | 6/10* | 0/10* | 0/2* |
| `core/discovery/surface_config.py` | 38 | 3/10 | 2/10 | 1/2* |
| `core/discovery/walk.py` | 158 | 4/10* | 4/10* | 1/2* |
| `core/eventbus/adapters/claude.py` | 16 | 9/10 | 0/10 | - |
| `core/eventbus/adapters/claude_calls.py` | 89 | 7/10* | 0/10* | - |
| `core/eventbus/adapters/claude_harness.py` | 84 | 6/10 | 0/10 | - |
| `core/eventbus/adapters/claude_hooks.py` | 60 | 7/10* | 0/10* | - |
| `core/eventbus/adapters/claude_images.py` | 96 | 7/10 | 0/10 | - |
| `core/eventbus/adapters/claude_launch.py` | 5 | 2/5* | 0/5* | - |
| `core/eventbus/adapters/claude_requests.py` | 213 | 6/10 | 0/10 | - |
| `core/eventbus/adapters/claude_rows.py` | 56 | 8/10* | 0/10* | - |
| `core/eventbus/adapters/claude_transcript.py` | 165 | 7/9 | 0/9 | - |
| `core/eventbus/adapters/claude_workflows.py` | 59 | 9/9* | 0/9* | - |
| `core/eventbus/context_text.py` | 64 | 10/10 | 0/10 | - |
| `core/eventbus/dispatcher.py` | 23 | 7/10* | 0/10* | - |
| `core/eventbus/port.py` | 8 | 6/8 | 0/8 | - |
| `core/eventbus/query.py` | 2 | 2/2* | 0/2* | - |
| `core/eventbus/session_lookup.py` | 13 | 10/10 | 0/10 | - |
| `core/eventbus/stop_firings.py` | 23 | 9/10* | 0/10* | - |
| `core/eventbus/store.py` | 17 | 7/10 | 0/10 | - |
| `core/eventbus/tail.py` | 7 | 5/7* | 0/7* | - |
| `core/eventbus/transcript.py` | 200 | 7/10 | 0/10 | - |
| `core/heal/apply.py` | 55 | 7/10 | 6/10 | 0/2* |
| `core/heal/conformance.py` | 52 | 6/10* | 0/10* | 0/2* |
| `core/heal/fixers.py` | 35 | 6/10 | 0/10 | 0/2* |
| `core/heal/keyed.py` | 95 | 1/10* | 1/10* | 0/2* |
| `core/heal/mechanical_fixers.py` | 143 | 8/10 | 2/10 | 0/2* |
| `core/lint/client_checks.py` | 138 | 6/10* | 0/10* | 0/2* |
| `core/lint/content_checker.py` | 44 | 8/10* | 0/10* | 1/2* |
| `core/lint/content_queries.py` | 157 | 7/9* | 0/9* | 2/2* |
| `core/lint/harness.py` | 151 | 6/10 | 0/10 | 0/2* |
| `core/lint/harness_discovery.py` | 78 | 7/10* | 0/10* | 0/2* |
| `core/lint/harness_quality.py` | 58 | 9/10 | 0/10 | 0/2* |
| `core/lint/memory_checks.py` | 34 | 9/9* | 0/9* | 0/2* |
| `core/lint/rule_runner.py` | 62 | 5/10 | 3/10 | 1/2* |
| `core/lint/suppression.py` | 166 | 9/10* | 0/10* | 1/2* |
| `core/mapper/daemon.py` | 112 | 4/10 | 1/10 | 1/2* |
| `core/mapper/daemon_client.py` | 67 | 6/10* | 0/10* | 0/2* |
| `core/mapper/daemon_server.py` | 50 | 2/9 | 0/9 | 0/2* |
| `core/mapper/full_map_cache.py` | 28 | 4/10* | 0/10* | 0/2* |
| `core/mapper/map_cache.py` | 136 | 4/9 | 1/9 | 1/2* |
| `core/mapper/model_fetch.py` | 184 | 6/10* | 0/10* | 0/2* |
| `core/mapper/model_manifest.py` | 14 | 7/10 | 3/10 | 0/1* |
| `core/mapper/model_store.py` | 65 | 5/10* | 0/10* | 0/2* |
| `core/mapper/models.py` | 23 | 5/10* | 1/10* | 1/2* |
| `core/mapper/pipeline.py` | 146 | 3/9* | 0/9* | 0/2* |
| `core/pipeline/assemble.py` | 68 | 7/9* | 0/9* | 1/2* |
| `core/pipeline/check_one.py` | 127 | 3/10* | 3/10* | 0/2* |
| `core/pipeline/mapping.py` | 107 | 4/9 | 5/9 | 1/2* |
| `core/pipeline/named_targets.py` | 92 | 6/10* | 2/10* | 1/2* |
| `core/pipeline/server_gate.py` | 6 | 5/6 | 5/6 | 1/2* |
| `core/platform/adapters/api_client.py` | 161 | 8/10* | 0/10* | 1/2* |
| `core/platform/adapters/key_check.py` | 39 | 9/9 | 2/9 | 0/2* |
| `core/platform/adapters/payload.py` | 72 | 8/10* | 0/10* | 0/2* |
| `core/platform/adapters/server_lint.py` | 3 | 0/3* | 0/3* | 2/2* |
| `core/platform/adapters/sign_in.py` | 41 | 9/10* | 0/10* | 2/2* |
| `core/platform/config/api_key.py` | 51 | 9/9 | 0/9 | 2/2* |
| `core/platform/config/config.py` | 194 | 7/10* | 3/10* | 1/2* |
| `core/platform/config/run_context.py` | 40 | 8/10 | 6/10 | 0/1* |
| `core/platform/policy/exclusion.py` | 24 | 7/9* | 1/9* | 0/2* |
| `core/platform/policy/levels.py` | 17 | 7/10* | 0/10* | 0/2* |
| `core/platform/rules/registry.py` | 160 | 5/10* | 0/10* | 1/2* |
| `core/platform/runtime/merger.py` | 95 | 10/10 | 2/10 | 1/2* |
| `core/xray/artifacts.py` | 86 | 2/10 | 0/10 | - |
| `core/xray/cost.py` | 95 | 9/10* | 0/10* | - |
| `core/xray/derive.py` | 85 | 6/10 | 0/10 | - |
| `core/xray/facts.py` | 17 | 6/9* | 0/9* | - |
| `core/xray/funnel.py` | 26 | 4/10 | 0/10 | - |
| `core/xray/graph/agents.py` | 249 | 8/10* | 0/10* | - |
| `core/xray/graph/build.py` | 56 | 5/9 | 0/9 | - |
| `core/xray/graph/builtin.py` | 54 | 5/10* | 0/10* | - |
| `core/xray/graph/bursts.py` | 14 | 8/9 | 0/9 | - |
| `core/xray/graph/compaction_files.py` | 94 | 8/8* | 0/8* | - |
| `core/xray/graph/composition.py` | 158 | 9/10 | 0/10 | - |
| `core/xray/graph/hook_sources.py` | 130 | 9/10* | 0/10* | - |
| `core/xray/graph/in_context.py` | 156 | 8/10 | 0/10 | - |
| `core/xray/graph/mcp_sources.py` | 68 | 2/8* | 0/8* | - |
| `core/xray/graph/port.py` | 5 | 4/4 | 0/4 | - |
| `core/xray/graph/shapes.py` | 35 | 4/8* | 0/8* | - |
| `core/xray/graph/sources.py` | 41 | 4/10 | 0/10 | - |
| `core/xray/graph/spine.py` | 131 | 5/10* | 0/10* | - |
| `core/xray/graph/workflows.py` | 24 | 4/9 | 0/9 | - |
| `core/xray/pages.py` | 78 | 8/10 | 0/10 | - |
| `core/xray/session.py` | 186 | 3/10 | 0/10 | - |
| `core/xray/sessions.py` | 49 | 9/10* | 0/10* | - |
| `core/xray/tally.py` | 3 | 3/3 | 0/3 | - |
| `core/xray/vocabulary.py` | 26 | 3/10* | 0/10* | - |
| `formatters/github.py` | 25 | 8/10* | 2/10* | 1/2* |
| `formatters/json.py` | 84 | 7/9* | 0/9* | 0/2* |
| `formatters/listed_reasons.py` | 1 | 1/1* | 0/1* | 0/1* |
| `formatters/mcp.py` | 169 | 8/10 | 2/10 | 0/2* |
| `formatters/mcp_view.py` | 153 | 9/10* | 1/10* | 0/2* |
| `formatters/text/display.py` | 149 | 5/9 | 1/9 | 0/1* |
| `formatters/text/not_evaluated.py` | 21 | 9/10* | 2/10* | 1/2* |
| `formatters/text/notices.py` | 50 | 7/10 | 0/10 | 0/2* |
| `formatters/text/rules.py` | 62 | 5/10* | 0/10* | 0/2* |
| `formatters/text/score.py` | 7 | 6/7 | 0/7 | 0/2* |
| `formatters/text/scorecard.py` | 217 | 8/9* | 2/9* | 1/2* |
| `interfaces/cli/check_command.py` | 23 | 4/10 | 3/10 | 1/2* |
| `interfaces/cli/check_flow.py` | 177 | 5/10* | 2/10* | 0/2* |
| `interfaces/cli/check_notices.py` | 74 | 2/10 | 1/10 | 0/2* |
| `interfaces/cli/check_orchestration.py` | 82 | 8/10* | 1/10* | 1/2* |
| `interfaces/cli/check_pipeline.py` | 62 | 2/9* | 1/9* | 1/2* |
| `interfaces/cli/check_support.py` | 33 | 7/10* | 2/10* | 0/2* |
| `interfaces/cli/heal.py` | 57 | 5/10 | 3/10 | 0/2* |
| `interfaces/cli/output_formats.py` | 2 | 0/2* | 0/2* | 0/2* |
| `interfaces/cli/xray_server.py` | 152 | 8/10 | 0/10 | 0/2* |
| `interfaces/mcp/server.py` | 105 | 3/9* | 3/9* | 0/2* |
| `interfaces/mcp/tools.py` | 56 | 6/8 | 3/8 | 0/2* |
| `interfaces/mcp/validate_state.py` | 2 | 1/2* | 1/2* | 0/2* |
| `interfaces/mcp/validate_targets.py` | 45 | 7/10* | 5/10* | 2/2* |
