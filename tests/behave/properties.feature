@subsys_diagnostic @subsys_server
Feature: Every `ails check` run holds the same properties in every output format
  A defect that lived in the composed run (a rule left on after it was disabled, a total
  that no longer equals its parts, a format that dropped a finding, an exit code that
  ignored the findings) is not one expected output for one fixture. These scenarios drive
  the REAL `ails` binary and the REAL MCP server over a fixture set, in text, JSON,
  `github` and MCP, and check these properties on every run:

    - a disabled rule appears in no output;
    - the total equals m_probe + client + server;
    - text, JSON, `github` and MCP carry one finding set for the same run;
    - the exit code matches the findings and the run state;
    - every file the run reports had its content check run: its atoms are in the one request the
      run sent to the service, or, for a file the scenario's list expects not evaluated, the report lists
      it with exactly that reason (a file expected checked is never listed as not evaluated);
    - that one request carries exactly the checked files, no file dropped and none extra;
    - a file named on the command line carries the content stage's own finding (a content rule only that
      stage reports) in text, JSON, `github` and MCP;
    - the findings the service answers with appear in text, JSON, `github` and MCP.

  A run talks to one of three things, by its examples' tag. `@offline` examples run with no server.
  `@standin` examples run against a service stand-in that records each request the run sends and
  answers with one canned finding per file the request carries. `@api` examples run through a
  recording proxy in front of the local dev api (`AILS_LOCAL_API_URL`, default http://localhost:8001),
  so the findings are the real server's; the suite never starts an api, and skips LOUDLY when
  nothing answers at that address. A scenario whose run never reached its service
  fails; none passes without having reached it.

  @property @e2e @regression
  @module:src/reporails_cli/formatters/json.py @module:src/reporails_cli/formatters/github.py
  @module:src/reporails_cli/formatters/text/display.py @module:src/reporails_cli/formatters/mcp.py
  @module:src/reporails_cli/interfaces/cli/check_flow.py
  @subsys_cli_ux @subsys_mcp
  Scenario Outline: One run of <fixture> carries one finding set, a total that adds up, and an honest exit code
    Given the fixture project "<fixture>"
    When I run every output format
    Then text, JSON, GitHub and MCP carry one finding set
    And the total equals m_probe plus client plus server in JSON and MCP
    And every command-line format exits as its findings say

    @offline
    Examples:
      | fixture       |
      | claude_only   |
      | multi_agent   |
      | settings_json |
      | directives    |

    @offline @standin @requires_model
    Examples:
      | fixture       |
      | claude_only   |
      | multi_agent   |
      | settings_json |
      | directives    |

    @api @requires_model
    Examples:
      | fixture     |
      | claude_only |
      | directives  |

  @property @e2e @regression
  @subsys_lint
  @module:src/reporails_cli/core/lint/suppression.py @module:src/reporails_cli/formatters/json.py
  @module:src/reporails_cli/formatters/github.py @module:src/reporails_cli/formatters/text/display.py
  @module:src/reporails_cli/formatters/mcp.py @module:src/reporails_cli/interfaces/cli/check_flow.py
  @subsys_cli_ux @subsys_mcp
  Scenario Outline: A disabled rule appears in no output of <fixture>
    Given the fixture project "<fixture>"
    When I disable every rule the run reports
    And I run every output format
    Then no output names a disabled rule
    And the total equals m_probe plus client plus server in JSON and MCP
    And every command-line format exits as its findings say

    @offline
    Examples:
      | fixture       |
      | claude_only   |
      | multi_agent   |
      | settings_json |
      | directives    |

    @offline @standin @requires_model
    Examples:
      | fixture       |
      | claude_only   |
      | multi_agent   |
      | settings_json |
      | directives    |

    @api @requires_model
    Examples:
      | fixture     |
      | claude_only |
      | directives  |

  @property @e2e @regression
  @subsys_cli_ux
  @module:src/reporails_cli/core/platform/config/config.py @module:src/reporails_cli/interfaces/cli/check_flow.py
  @module:src/reporails_cli/interfaces/mcp/server.py
  @subsys_mcp @subsys_platform @subsys_plugin_ux
  Scenario: A config that cannot be read stops every format
    Given the fixture project "directives"
    And a project config that cannot be read
    When I run every output format
    Then every command-line format exits 2 and reports no finding
    And MCP replies config_unreadable

  @property @e2e @regression
  @subsys_api
  @module:src/reporails_cli/core/platform/adapters/payload.py @module:src/reporails_cli/core/platform/adapters/api_client.py
  @module:src/reporails_cli/formatters/json.py @module:src/reporails_cli/formatters/github.py
  @module:src/reporails_cli/formatters/text/display.py @module:src/reporails_cli/formatters/mcp.py
  @subsys_gates @subsys_mcp @subsys_platform
  Scenario Outline: Every file of <fixture> had its content checked, in one request, and the service's findings are shown
    Given the fixture project "<fixture>"
    When I run every output format
    Then every checked file had its content check run
    And the content check was one request carrying exactly the checked files
    And the service's findings are in every output format

    @offline @standin @requires_model
    Examples:
      | fixture       |
      | claude_only   |
      | multi_agent   |
      | settings_json |
      | directives    |

    @api @requires_model
    Examples:
      | fixture       |
      | claude_only   |
      | multi_agent   |
      | settings_json |
      | directives    |

  @property @e2e @regression @standin @requires_model
  @subsys_cli_ux
  @module:src/reporails_cli/formatters/text/file_groups.py @module:src/reporails_cli/formatters/text/scorecard.py
  @module:src/reporails_cli/formatters/text/verdict.py @module:src/reporails_cli/formatters/json.py
  @module:src/reporails_cli/interfaces/cli/check_flow.py @module:src/reporails_cli/interfaces/cli/check_notices.py
  Scenario: A named folder holding a scored file with no finding reads the same in every view
    Given a named folder holding a scored file with no finding
    When I run the project file and the folder in text without -v and in JSON
    Then the stderr line, the text sections and JSON name the same files
    And the text total, the section counts and the JSON total agree
    And the fix call to action is printed

  @property @e2e @regression @standin @requires_model
  @subsys_cli_ux
  @module:src/reporails_cli/formatters/text/display.py @module:src/reporails_cli/formatters/text/file_groups.py
  @module:src/reporails_cli/formatters/text/scorecard.py @module:src/reporails_cli/formatters/json.py
  @module:src/reporails_cli/formatters/text/verdict.py @module:src/reporails_cli/interfaces/cli/check_flow.py
  @module:src/reporails_cli/interfaces/cli/check_notices.py
  Scenario: A named folder whose files all score with no finding reads the same in every view
    Given a named folder whose files are all scored with no finding
    When I run the project file and the folder in text without -v and in JSON
    Then the run reported no finding in any view
    And no fix call to action is printed
    And the stderr line, the text sections and JSON name the same files
    And the text total, the section counts and the JSON total agree

  @property @e2e @regression @standin @requires_model
  @subsys_cli_ux
  @module:src/reporails_cli/formatters/text/display.py @module:src/reporails_cli/formatters/text/file_groups.py
  @module:src/reporails_cli/formatters/text/scorecard.py @module:src/reporails_cli/formatters/text/display_constants.py
  @module:src/reporails_cli/formatters/json.py
  Scenario: A settings file listed beside a folder reads the same in every view
    Given a named folder and a settings file holding a finding
    When I run the project file, the folder and the settings file in text without -v and in JSON
    Then the text report prints a Config section holding a finding beside another section
    And the Config Summary row reads not scored with its finding count
    And the text total, the section counts and the JSON total agree

  @property @e2e @regression @standin @requires_model
  @subsys_cli_ux
  @module:src/reporails_cli/formatters/text/display.py @module:src/reporails_cli/formatters/text/scorecard.py
  @module:src/reporails_cli/formatters/text/item_scorecard.py
  Scenario: Two rules files beside a clean settings file keep their per-file bars
    Given a project of two rules files and a clean settings file
    When I run the project in text without -v and in JSON
    Then the Summary prints a bar for each rules file and no capabilities line

  @property @e2e @regression @standin @requires_model
  @subsys_cli_ux
  @module:src/reporails_cli/formatters/text/display.py @module:src/reporails_cli/formatters/text/scorecard.py
  @module:src/reporails_cli/formatters/text/display_constants.py @module:src/reporails_cli/formatters/json.py
  Scenario: An unscored settings file that prints no section reads the same in every view
    Given a project whose clean settings file is not scored
    When I run the project in text without -v and in JSON
    Then the text report prints one section and no Summary rows
    And the Scope lists the capabilities
    And the text total, the section counts and the JSON total agree

  @property @e2e @regression @standin @requires_model
  @subsys_cli_ux
  @module:src/reporails_cli/formatters/text/display.py @module:src/reporails_cli/formatters/text/file_groups.py
  @module:src/reporails_cli/formatters/text/scorecard.py @module:src/reporails_cli/formatters/json.py
  Scenario: A Copilot main file listed beside a folder is in the Main section and reads the same in every view
    Given a named folder and a Copilot main file
    When I run the project file, the folder and the Copilot main file in text without -v and in JSON
    Then the text report lists the Copilot main file in its Main section
    And the text total, the section counts and the JSON total agree

  @property @e2e @regression
  @subsys_api
  @module:src/reporails_cli/core/pipeline/named_targets.py
  @module:src/reporails_cli/core/platform/adapters/payload.py @module:src/reporails_cli/core/platform/adapters/api_client.py
  @module:src/reporails_cli/formatters/json.py @module:src/reporails_cli/formatters/github.py
  @module:src/reporails_cli/formatters/text/display.py @module:src/reporails_cli/formatters/mcp.py
  @subsys_gates @subsys_lint @subsys_mcp @subsys_platform
  Scenario Outline: <shape> named on the command line has its content checked, in one request, and the service's findings are shown
    Given a project where <shape> is named on the command line
    When I run every output format
    Then every checked file had its content check run
    And the content check was one request carrying exactly the checked files
    And the content stage's own finding is on every checked file in every output format
    And the service's findings are in every output format

    @offline @standin @requires_model
    Examples:
      | shape                         |
      | a file no agent loads         |
      | a folder holding such a file  |
      | a standalone docs file        |
      | a file outside the project    |

    @api @requires_model
    Examples:
      | shape                         |
      | a file no agent loads         |
      | a folder holding such a file  |
      | a standalone docs file        |
      | a file outside the project    |
