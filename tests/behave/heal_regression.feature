@subsys_heal
Feature: `ails check` flags a healed file that has slipped since the heal
  After a heal keeps a file, a later plain `ails check` says which healed file now
  scores lower or has its findings back; a file that held up stays quiet, and a
  project nobody healed shows nothing. The scenarios drive the REAL `ails` binary
  offline, so the comparison is on findings.

  @e2e
  @subsys_diagnostic
  @module:src/reporails_cli/core/heal/record.py @module:src/reporails_cli/formatters/text/heal_regressions.py
  @module:src/reporails_cli/formatters/json.py
  Scenario: A healed file whose findings came back is named in the text and the JSON output
    Given a git project with two files that have findings
    And a heal record that holds "CLAUDE.md" with no findings and ".claude/rules/style.md" as the run finds it
    When I run "ails check --offline"
    Then the output has one "Since the last heal:" line, for "CLAUDE.md", naming its findings back
    When I run "ails check --offline --format json"
    Then the JSON "heal_regressions" names only "CLAUDE.md" with the rules that grew

  @e2e @regression @requires_model
  @module:src/reporails_cli/interfaces/cli/heal.py @module:src/reporails_cli/core/heal/fixers.py
  @subsys_cli_ux
  Scenario: A missing-section suggestion for a named file no agent loads names that file
    Given a git project with a "prompts/copy.md" that no agent loads and a service that signs the caller in
    When I run "ails check" on "prompts/copy.md" with the heal preview
    Then every missing-section suggestion names "prompts/copy.md"

  @e2e @regression @requires_model
  @module:src/reporails_cli/interfaces/cli/heal.py @module:src/reporails_cli/core/heal/fixers.py
  @subsys_cli_ux
  Scenario: Each file named with another main file gets its own missing-section suggestions
    Given a git project with a "prompts/copy.md" that no agent loads and a service that signs the caller in
    When I preview the heal of the two files "prompts/copy.md" and "CLAUDE.md"
    Then each missing-section suggestion is named once for "prompts/copy.md" and once for "CLAUDE.md"

  @e2e
  @subsys_diagnostic
  @module:src/reporails_cli/core/heal/record.py @module:src/reporails_cli/formatters/text/heal_regressions.py
  @module:src/reporails_cli/formatters/json.py
  Scenario: A project with no heal record shows nothing
    Given a git project with two files that have findings
    When I run "ails check --offline"
    Then the output has no "Since the last heal:" line
    When I run "ails check --offline --format json"
    Then the JSON "heal_regressions" is empty
