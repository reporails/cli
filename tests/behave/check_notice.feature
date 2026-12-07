@subsys_cli_ux @subsys_diagnostic
@module:src/reporails_cli/interfaces/cli/check_notices.py
Feature: The notice on a named file no agent loads says "checked" only when its content checks ran
  A named markdown file no agent loads is told it is checked on its own only when its content checks ran;
  a run that could not run them says so and never says "checked".

  @e2e @regression @requires_model
  @module:src/reporails_cli/core/pipeline/named_targets.py
  @subsys_lint
  Scenario: A file whose content checks ran is told it is checked on its own
    Given a git project with a "prompts/review.md" that no agent loads
    When I run "ails check" on the named target "prompts/review.md" as json
    Then the notice on "prompts/review.md" says it is checked on its own

  @e2e @regression @requires_model
  @subsys_api
  @module:src/reporails_cli/core/platform/adapters/api_client.py
  @subsys_gates @subsys_platform
  Scenario: A file is told it is scored when the server returned a score for the run
    Given a service that accepts the caller and returns a score for the run
    And a git project with a "prompts/review.md" that no agent loads
    When I run "ails check" online against the service on the file "prompts/review.md"
    Then the notice on "prompts/review.md" says it is checked and scored

  @e2e @regression @requires_model
  @subsys_api
  @module:src/reporails_cli/core/platform/adapters/api_client.py
  @subsys_gates @subsys_platform
  Scenario: A file is told it was checked without a score when the server leg failed, though the run is online
    Given a service that accepts the caller but fails the diagnosis
    And a git project with a "prompts/review.md" that no agent loads
    When I run "ails check" online against the service on the file "prompts/review.md"
    Then the notice on "prompts/review.md" says it is checked without a score and never says scored

  @e2e @regression
  @module:src/reporails_cli/core/pipeline/named_targets.py
  @subsys_lint
  Scenario: A file whose content checks could not run is never told it is checked
    Given a git project with a "prompts/review.md" that no agent loads
    When I run "ails check" without the model runtime on the file "prompts/review.md"
    Then the notice on "prompts/review.md" says its content checks did not run and never says checked
