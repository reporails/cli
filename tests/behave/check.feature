@subsys_cli_ux @subsys_diagnostic
@module:src/reporails_cli/interfaces/cli/check_flow.py
Feature: `ails check` scores and validates instruction files end-to-end
  `ails check` is the artifact a user (and the CI harness) actually invokes. These
  scenarios drive the REAL `ails` console script via subprocess against a real
  project on disk — the composed discovery → map → classify → score pipeline, exit
  code derivation, and both the text and JSON formatters.

  Each scenario is a SEAM or a GUARD, never a shape assertion: it reddens the
  moment the behavior it demonstrates breaks.

  @e2e
  Scenario: The --strict flag turns findings into a non-zero CI gate
    Given a git project whose CLAUDE.md has error findings
    When I run "ails check"
    Then the check exits 0
    When I run "ails check --strict"
    Then the check exits non-zero

  @e2e @regression
  @module:src/reporails_cli/formatters/json.py
  Scenario: Every JSON finding carries the finding-tuple contract
    Given a git project whose CLAUDE.md has error findings
    When I run "ails check --format json"
    Then the check exits 0
    And every finding carries the keys line, severity, rule, category, message
    And no finding carries a leverage key

  @e2e @regression
  @module:src/reporails_cli/formatters/json.py
  Scenario: Scoring is deterministic across runs and reacts to persisted edits
    Given a git project whose CLAUDE.md has error findings
    When I run "ails check --format json"
    And I run "ails check --format json"
    Then the last two runs report identical findings
    When the CLAUDE.md is rewritten to a richer instruction set
    And I run "ails check --format json"
    Then the findings differ from the first run

  @e2e @regression
  @module:src/reporails_cli/core/discovery/project_root.py @module:src/reporails_cli/core/classify/vcs.py
  @subsys_classify @subsys_discovery
  Scenario: A folder inside a git repository is not reported as untracked
    Given a git project with a "sub/CLAUDE.md" and no ".git" in "sub"
    When I run "ails check" on the project's "sub" folder from outside the project
    Then the check exits 0
    And the run reports no "CORE:G:0001" finding

  @e2e @regression
  @module:src/reporails_cli/core/discovery/project_root.py @module:src/reporails_cli/core/classify/vcs.py
  @subsys_classify @subsys_discovery
  Scenario: A folder with no git repository above it is reported as untracked
    Given a project folder with a CLAUDE.md and no git repository above it
    When I run "ails check --format json"
    Then the check exits 0
    And the run reports a "CORE:G:0001" finding

  @e2e @regression
  @module:src/reporails_cli/core/discovery/project_root.py @module:src/reporails_cli/core/platform/config/config.py
  @subsys_discovery @subsys_platform
  Scenario: A file inside the folder the command runs in keeps that folder as the project root
    Given a git project whose "sub/CLAUDE.md" has findings that the project config disables
    When I run "ails check sub/CLAUDE.md --format json"
    Then the check exits 0
    And that file carries none of the disabled rules

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/discovery/project_root.py @module:src/reporails_cli/formatters/json.py
  @subsys_discovery
  Scenario: A file in another project folder roots at its own folder
    Given a git project "proj" elsewhere with a CLAUDE.md and a "docs/CLAUDE.md"
    When I run "ails check" on "proj/CLAUDE.md" from the folder beside it
    Then the check exits 0
    And the json files map contains only "CLAUDE.md"
    When I run "ails check" on "proj/docs/CLAUDE.md" from the folder beside it
    Then the json files map contains only "CLAUDE.md"

  @e2e @regression
  @module:src/reporails_cli/interfaces/cli/check_notices.py @module:src/reporails_cli/core/discovery/project_root.py
  @subsys_discovery
  Scenario: A rule file checked from outside its project says it is not listed there
    Given a git project "proj" elsewhere with a ".claude/rules/x.md" rule file
    When I run "ails check" on "proj/.claude/rules/x.md" from the folder beside it
    Then the check exits 0
    And the notice names "proj/.claude/rules/x.md" and says to run ails check in the project's folder

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/discovery/project_root.py @module:src/reporails_cli/formatters/json.py
  @subsys_discovery
  Scenario: A folder inside ~/.claude checks only that folder
    Given a home agent folder with a CLAUDE.md and a "skills/demo/SKILL.md"
    When I run "ails check" on the home "skills" folder from a project folder
    Then the check exits 0
    And the json files map contains only "skills/demo/SKILL.md"

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/discovery/project_root.py @module:src/reporails_cli/formatters/json.py
  @subsys_discovery
  Scenario: A folder inside ~/.claude checks its files when the home folder is reached through a link
    Given the home folder is reached through a link
    And a home agent folder with a CLAUDE.md and a "skills/demo/SKILL.md"
    When I run "ails check" on the home "skills" folder from a project folder
    Then the check exits 0
    And the json files map contains only "skills/demo/SKILL.md"

  @e2e @regression
  @module:src/reporails_cli/core/discovery/project_root.py
  @subsys_discovery
  Scenario: A rule file linked from outside its project is checked within that project
    Given a git project whose ".claude/rules/style.md" links to a file outside it
    When I run "ails check" on the linked file from the project folder
    Then the check exits 0
    And the run checked ".claude/rules/style.md" relative to its project root
    And the output does not say the file is not an instruction file

  @e2e @regression
  @module:src/reporails_cli/core/discovery/project_root.py
  @subsys_discovery
  Scenario: A dotfiles-linked file under ~/.claude keeps its user-level root
    Given a home rule file that links to a dotfiles folder
    When I run "ails check" on the linked home rule file from a project folder
    Then the check exits 0
    And the run checked "rules/style.md" relative to its project root
    And the output does not say the file is not an instruction file

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/discovery/project_root.py @module:src/reporails_cli/formatters/json.py
  @subsys_discovery
  Scenario: A rules folder linked to a dotfiles folder is checked as part of the project's .claude folder
    Given a git project whose ".claude/rules" folder links to a dotfiles folder
    When I run "ails check .claude --format json"
    Then the check exits 0
    And the json files map contains only ".claude/rules/style.md"

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/discovery/project_root.py @module:src/reporails_cli/formatters/json.py
  @subsys_discovery
  Scenario: A linked file in a ~/.claude folder that links to a dotfiles folder keeps its user-level root
    Given a home ".claude" folder that links to a dotfiles folder whose CLAUDE.md is a link
    When I run "ails check" on the home "CLAUDE.md" file from a project folder
    Then the check exits 0
    And the run checked "CLAUDE.md" relative to its project root
    And the json files map contains only "CLAUDE.md"

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/discovery/project_root.py @module:src/reporails_cli/formatters/json.py
  @subsys_discovery
  Scenario: No target inside a ~/.claude folder checks that folder like a dot does
    Given a home agent folder with a CLAUDE.md and a "skills/demo/SKILL.md"
    When I run "ails check" with no target from the home "skills" folder
    Then the check exits 0
    And the json files map contains only "skills/demo/SKILL.md"

  @e2e @regression @requires_model
  @module:src/reporails_cli/interfaces/cli/check_notices.py
  Scenario: A file in the folder the command runs in is not told to move
    Given a git project with a "docs/guide.md" that is not an instruction file
    When I run "ails check docs/guide.md"
    Then the notice says "docs/guide.md" is not loaded by an agent and is checked on its own, with no advice to move

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/pipeline/mapping.py @module:src/reporails_cli/formatters/json.py
  @module:src/reporails_cli/formatters/text/display.py
  @subsys_lint
  Scenario: A named file no agent loads is checked and scored on its own
    Given a git project with a "prompts/review.md" that no agent loads
    When I run "ails check" on the named target "prompts/review.md" as json
    Then the check exits 0
    And "prompts/review.md" carries a "CORE:C:0058" finding
    And the text run of "prompts/review.md" shows it in the Standalone panel

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/pipeline/mapping.py @module:src/reporails_cli/core/pipeline/check_one.py
  @module:src/reporails_cli/formatters/json.py
  @subsys_lint
  Scenario: A named file no agent loads gets the content findings of the same text in CLAUDE.md
    Given a git project whose CLAUDE.md and "prompts/copy.md", a file no agent loads, hold the same instructions
    When I run "ails check" on the named target "CLAUDE.md" as json
    And I keep the finding set of "CLAUDE.md"
    And I keep the client check count
    And I run "ails check" on the named target "prompts/copy.md" as json
    Then the check exits 0
    And the json client check count is 1 times the kept one, which is above zero
    And "prompts/copy.md" carries findings of "CORE:C:0005", "CORE:C:0027" and "CORE:C:0019"
    And the finding set of "prompts/copy.md" equals the kept one

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/pipeline/mapping.py @module:src/reporails_cli/core/pipeline/check_one.py
  @module:src/reporails_cli/formatters/json.py
  @subsys_lint
  Scenario: Each file of a folder of no-agent files gets the content findings of the same text in CLAUDE.md
    Given a git project whose CLAUDE.md and the "prompts" folder files "copy.md" and "copy2.md", files no agent loads, hold the same instructions
    When I run "ails check" on the named target "CLAUDE.md" as json
    And I keep the finding set of "CLAUDE.md"
    And I keep the client check count
    And I run "ails check" on the named target "prompts" as json
    Then the check exits 0
    And the json client check count is 2 times the kept one, which is above zero
    And "prompts/copy2.md" carries findings of "CORE:C:0005", "CORE:C:0027" and "CORE:C:0019"
    And the finding set of "prompts/copy.md" equals the kept one
    And the finding set of "prompts/copy2.md" equals the kept one

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/pipeline/mapping.py @module:src/reporails_cli/formatters/json.py
  @module:src/reporails_cli/formatters/text/display.py
  @subsys_lint
  Scenario: A named file carries no format-matched rule and a file reached only by a link keeps the Referenced panel
    Given a git project with a "prompts/review.md" that no agent loads
    When I run "ails check" on the named target "prompts/review.md" as json
    Then "prompts/review.md" carries a "CORE:C:0058" finding
    And no path-scoped rule file rule is reported for "prompts/review.md"
    Given a git project whose CLAUDE.md links "prompts/review.md" under generic_scanning
    When I run "ails check" with no target as json
    Then "prompts/review.md" carries a "CORE:S:0056" finding
    And no path-scoped rule file rule is reported for "prompts/review.md"
    And "prompts/review.md" is in the Referenced panel with no score of its own

  @e2e @regression
  @module:src/reporails_cli/core/pipeline/mapping.py @module:src/reporails_cli/formatters/text/display.py
  @subsys_lint
  Scenario Outline: A named file an @ import reaches is not called standalone
    Given <project>
    When I run "ails check" as text on the named targets "CLAUDE.md" and "docs/extra.md"
    Then "docs/extra.md" is not called standalone in the text run

    Examples:
      | project                                                                      |
      | a git project whose CLAUDE.md imports "docs/extra.md" and sets no generic_scanning |
      | a git project whose CLAUDE.md imports "docs/extra.md" under generic_scanning       |

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/pipeline/mapping.py @module:src/reporails_cli/formatters/text/display.py
  @subsys_lint
  Scenario Outline: A named file reached only by a link is standalone
    Given <project>
    When I run "ails check" as text on the named targets "CLAUDE.md" and "prompts/linked.md"
    Then "prompts/linked.md" is called standalone in the text run

    Examples:
      | project                                                                                  |
      | a git project whose CLAUDE.md links "prompts/linked.md" and sets no generic_scanning |
      | a git project whose CLAUDE.md links "prompts/linked.md" and sets generic_scanning    |

  @e2e @regression @api @requires_model
  @subsys_api
  @module:src/reporails_cli/core/platform/adapters/api_client.py @module:src/reporails_cli/core/platform/adapters/payload.py
  @module:src/reporails_cli/core/pipeline/mapping.py @module:src/reporails_cli/formatters/json.py
  @subsys_gates @subsys_lint @subsys_platform @subsys_server
  Scenario: A named file no agent loads is scored on its own, alone and in a batch
    Given a git project with CLAUDE.md and prompts "review.md", "plan.md" and "fix.md" that no agent loads
    When I run "ails check" against the local api on the named target "prompts/review.md" as json
    Then "prompts/review.md" is scored and carries "CORE:C:0043" and not "CORE:S:0056"
    When I keep the score of "prompts/review.md"
    And I run "ails check" against the local api on the named targets "CLAUDE.md" "prompts/review.md" "prompts/plan.md" "prompts/fix.md" as json
    Then every prompts file is scored and the score of "prompts/review.md" equals the kept one

  @e2e @regression
  @subsys_server
  @module:src/reporails_cli/interfaces/mcp/validate_targets.py @module:src/reporails_cli/interfaces/mcp/tools.py
  @module:src/reporails_cli/formatters/json.py
  @subsys_mcp @subsys_plugin_ux
  Scenario: A named CLAUDE.md that is a link keeps its findings in validate, as in check
    Given a git project whose CLAUDE.md is a link to "docs/main.md"
    When I run "ails check" on the named target "CLAUDE.md" as json
    And MCP validate checks the path "CLAUDE.md"
    Then the validate reply has the findings of the check and a Main surface

  @e2e @regression
  @subsys_server
  @module:src/reporails_cli/interfaces/mcp/validate_targets.py @module:src/reporails_cli/formatters/text/display.py
  @subsys_mcp @subsys_plugin_ux
  Scenario: A named file an @ import reaches is not standalone, alone or in targets
    Given a git project whose CLAUDE.md imports "docs/extra.md" and sets no generic_scanning
    When I run "ails check" on the named target "docs/extra.md" as text
    Then "docs/extra.md" is not called standalone in the text run
    When MCP validate checks the path "docs/extra.md"
    Then the validate reply shows an Imported surface
    When MCP validate checks the project with targets "docs/extra.md"
    Then the validate reply shows an Imported surface

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/pipeline/mapping.py @module:src/reporails_cli/formatters/json.py
  @subsys_lint
  Scenario: A named file reached only by a link gets no broken-link check
    Given a git project whose CLAUDE.md links "prompts/linked.md" and sets generic_scanning
    When I run "ails check" on the named targets "CLAUDE.md" and "prompts/linked.md" as json
    Then "prompts/linked.md" is checked and carries no "CORE:S:0056"

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/pipeline/agent_listing.py @module:src/reporails_cli/formatters/text/display.py
  @subsys_lint
  Scenario: A named file no agent loads in an agents folder is not counted as an agent
    Given a git project with CLAUDE.md and an unlisted "docs/agents/reviewer.md"
    When I run "ails check" as text on the named targets "CLAUDE.md" and "docs/agents/reviewer.md"
    Then the text run shows no Agents surface and counts no agent

  @e2e @regression
  @module:src/reporails_cli/core/pipeline/mapping.py @module:src/reporails_cli/formatters/text/display.py
  @subsys_lint
  Scenario: A file the referenced listing reaches stays Referenced
    Given a git project whose CLAUDE.md links "prompts/review.md" under generic_scanning
    When I run "ails check" on the named target "referenced" as text
    Then the text run shows "prompts/review.md" in the Referenced panel

  @e2e @regression
  @module:src/reporails_cli/interfaces/cli/check_notices.py
  Scenario: Several named files no agent loads get one notice with their count
    Given a git project with four prompts no agent loads
    When I run "ails check" on the named target "prompts/" as text
    Then one notice says 4 named files are not loaded by any agent in this project

  @e2e @regression
  @module:src/reporails_cli/interfaces/cli/check_notices.py @module:src/reporails_cli/formatters/json.py
  Scenario: A named file another agent loads is not standalone under an explicit agent
    Given a git project with CLAUDE.md and a ".github/copilot-instructions.md"
    When I run "ails check" with agent "claude" on the named target ".github/copilot-instructions.md" as json
    Then the output does not say ".github/copilot-instructions.md" is not loaded
    And the output reports ".github/copilot-instructions.md" not evaluated because Copilot loads it

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/pipeline/mapping.py @module:src/reporails_cli/formatters/json.py
  @module:src/reporails_cli/formatters/text/display.py
  @subsys_lint
  Scenario: A named folder checks the markdown files under it
    Given a git project with a "prompts/review.md" that no agent loads
    When I run "ails check" on the named target "./prompts" as json
    Then "prompts/review.md" carries a "CORE:C:0058" finding
    When I run "ails check" on the named target "prompts" as text
    Then the output does not ask to create a CLAUDE.md

  @e2e @regression
  @module:src/reporails_cli/formatters/json.py @module:src/reporails_cli/formatters/text/not_evaluated.py
  Scenario: A named folder with no markdown is listed with its reason
    Given a git project with an "assets" folder holding only an image
    When I run "ails check" on the named target "assets" as json
    Then the json not_evaluated lists "assets" with the reason "no_markdown"
    When I run "ails check" on the named target "assets" as text
    Then the output names "assets" as not checked and does not ask to create a CLAUDE.md

  @e2e @regression
  @module:src/reporails_cli/interfaces/cli/check_notices.py @module:src/reporails_cli/formatters/json.py
  @module:src/reporails_cli/formatters/text/display.py
  Scenario: A word that is both a capability and a folder states the meaning it used
    Given a git copilot project with a "prompts" folder
    When I run "ails check" with agent "copilot" on the named target "prompts" as json
    Then the json notices say "prompts" was read as the capability, not the folder
    When I run "ails check" with agent "copilot" on the named target "prompts" as text
    Then the output says "prompts" was read as the capability, not the folder

  @e2e @regression
  @module:src/reporails_cli/formatters/json.py @module:src/reporails_cli/formatters/text/not_evaluated.py
  Scenario: A capability the agent does not have is reported by name
    Given a git copilot project with a "prompts" folder
    When I run "ails check" with agent "copilot" on the named target "@nosuchthing" as json
    Then the json not_evaluated lists the capability "@nosuchthing" with the reason "unknown_capability"
    When I run "ails check" with agent "copilot" on the named target "@nosuchthing" as text
    Then the output names "@nosuchthing" as not checked and does not ask to create a CLAUDE.md

  @e2e @regression
  @module:src/reporails_cli/formatters/json.py
  Scenario: The JSON output carries its format version
    Given a git project with a "prompts/review.md" that no agent loads
    When I run "ails check" with no target as json
    Then the json format_version is 2

  @e2e @regression
  @module:src/reporails_cli/core/discovery/exclusions.py @module:src/reporails_cli/formatters/json.py
  @subsys_discovery
  Scenario: A folder target skips the folder the config names and checks the one a flag would name
    Given a git project whose config excludes "a" and whose "a" and "b" folders each hold a CLAUDE.md with a TODO
    When I run "ails check --format json"
    Then the check exits 0
    And "CORE:C:0029" is reported for "b/CLAUDE.md" only

  @e2e @regression
  @module:src/reporails_cli/core/discovery/exclusions.py @module:src/reporails_cli/formatters/json.py
  @subsys_discovery
  Scenario: A folder target skips the folder the flag names too
    Given a git project whose config excludes "a" and whose "a" and "b" folders each hold a CLAUDE.md with a TODO
    When I run "ails check --exclude-dirs b --format json"
    Then the check exits 0
    And "CORE:C:0029" is reported for no file

  @e2e @regression
  @module:src/reporails_cli/core/discovery/exclusions.py @module:src/reporails_cli/formatters/json.py
  @subsys_discovery
  Scenario: A file target in the folder the project config excludes is still checked
    Given a git project whose config excludes "a" and whose "a" and "b" folders each hold a CLAUDE.md with a TODO
    When I run "ails check a/CLAUDE.md --format json"
    Then the check exits 0
    And "CORE:C:0029" is reported for "a/CLAUDE.md" only

  @e2e @regression
  @module:src/reporails_cli/core/discovery/exclusions.py @module:src/reporails_cli/formatters/json.py
  @subsys_discovery
  Scenario: A file target in the folder only the flag names is still checked
    Given a git project whose config excludes "a" and whose "a" and "b" folders each hold a CLAUDE.md with a TODO
    When I run "ails check b/CLAUDE.md --exclude-dirs b --format json"
    Then the check exits 0
    And "CORE:C:0029" is reported for "b/CLAUDE.md" only

  @e2e @regression
  @module:src/reporails_cli/core/discovery/exclusions.py @module:src/reporails_cli/formatters/json.py
  @subsys_discovery
  Scenario: An explicit list checks every file it names, whichever source names its folder
    Given a git project whose config excludes "a" and whose "a" and "b" folders each hold a CLAUDE.md with a TODO
    When I run "ails check a/CLAUDE.md b/CLAUDE.md --exclude-dirs b --format json"
    Then the check exits 0
    And "CORE:C:0029" is reported for "a/CLAUDE.md,b/CLAUDE.md" only
