@subsys_eventbus @subsys_cli_ux
Feature: Agent hook events are recorded and read back through the real binary

  @e2e
  @module:src/reporails_cli/interfaces/cli/entry.py @module:src/reporails_cli/core/eventbus/dispatcher.py
  @module:src/reporails_cli/core/eventbus/store.py @module:src/reporails_cli/core/eventbus/adapters/claude.py
  @module:src/reporails_cli/interfaces/cli/events_command.py @module:src/reporails_cli/core/eventbus/query.py
  Scenario: A whole Claude Code session is recorded in order and read back
    Given the recorded Claude Code session payloads
    When every payload is piped into "ails hook --agent claude" in order
    Then every hook call exited 0 with nothing on stdout
    And "ails events" returns the session's records in order with the right kinds and tool-use ids

  @e2e
  @module:src/reporails_cli/interfaces/cli/entry.py @module:src/reporails_cli/core/eventbus/store.py
  @module:src/reporails_cli/interfaces/cli/events_command.py @module:src/reporails_cli/core/eventbus/query.py
  Scenario: A resumed read returns only the records appended since the last read
    Given the recorded Claude Code session payloads
    When the first 10 payloads are piped into "ails hook --agent claude" in order
    And "ails events" is run and the "next" it printed is kept
    And the remaining payloads are piped into "ails hook --agent claude" in order
    Then "ails events --after" the kept "next" returns only the last 5 records
    And the "next" it printed is the byte size of the session's log

  @e2e
  @module:src/reporails_cli/interfaces/cli/entry.py @module:src/reporails_cli/core/eventbus/dispatcher.py
  @module:src/reporails_cli/core/eventbus/port.py @module:src/reporails_cli/interfaces/cli/events_command.py
  Scenario: Garbage on stdin never fails the hook and is recorded as a refusal
    Given the recorded Claude Code session payloads
    When the text "this is not json" is piped into "ails hook"
    Then every hook call exited 0 with nothing on stdout
    And "ails events" for the session "unknown" shows a refusal record

  @e2e
  @module:src/reporails_cli/interfaces/cli/entry.py @module:src/reporails_cli/core/eventbus/store.py
  Scenario: An unwritable store never fails the hook
    Given the recorded Claude Code session payloads
    And the event store location is a regular file
    When every payload is piped into "ails hook --agent claude" in order
    Then every hook call exited 0 with nothing on stdout

  @e2e
  @module:src/reporails_cli/interfaces/cli/events_command.py
  Scenario: A negative offset is refused
    Given the recorded Claude Code session payloads
    When "ails events --after -1" is run for the session
    Then the command exited 2 with no JSON on stdout
