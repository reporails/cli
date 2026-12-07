@subsys_cli_ux @subsys_api
Feature: `ails login` signs a machine in through the browser
  `ails login` is the command a user runs to connect this machine to their account.
  The scenario drives the REAL `ails` console script against a small local website
  stand-in: it starts a sign-in, answers "still pending" once, then approves. The
  home directory is a temp dir, so the stored sign-in is read back from the file the
  binary wrote.

  @e2e
  @module:src/reporails_cli/interfaces/cli/login_command.py @module:src/reporails_cli/interfaces/cli/login_flow.py
  @module:src/reporails_cli/core/platform/config/credentials.py @module:src/reporails_cli/core/platform/adapters/sign_in.py
  @subsys_platform
  Scenario: Signing in waits for the browser approval and stores the sign-in
    Given a website that approves the sign-in after one pending answer
    When I run "ails login" against that website
    Then the login exits 0
    And the login output says "Signed in as @octo (Pro)"
    And the login output shows the code "ABCD-EFGH"
    And the stored sign-in holds the issued token for "octo"
    And the website was asked twice for the token

  @e2e
  @module:src/reporails_cli/interfaces/cli/login_command.py @module:src/reporails_cli/interfaces/cli/login_flow.py
  @module:src/reporails_cli/core/platform/config/credentials.py @module:src/reporails_cli/core/platform/adapters/sign_in.py
  @subsys_platform
  Scenario: Logging out revokes the sign-in and removes the stored file
    Given a website that approves the sign-in after one pending answer
    When I run "ails login" against that website
    And I run "ails logout" against that website
    Then the login exits 0
    And the login output says "Logged out on this machine."
    And the website revoked the issued token
    And no sign-in is stored

  @e2e @regression
  @module:src/reporails_cli/interfaces/cli/login_flow.py @module:src/reporails_cli/core/platform/config/credentials.py
  @module:src/reporails_cli/core/platform/config/api_key.py
  @subsys_platform
  Scenario: A stored sign-in is not sent to a server the environment points at
    Given a recording website on an address that is not this machine's loopback
    And a stored sign-in for "octo" issued by a website that is not that address
    When I run "ails login" with "AILS_SERVER_URL" at that website
    Then the login exits 0
    And the login output says "not confirmed"
    And the login output says "is not sent to http://127.0.0.2"
    And the website received no request

  @e2e @regression
  @module:src/reporails_cli/interfaces/cli/login_flow.py @module:src/reporails_cli/core/platform/config/credentials.py
  @subsys_platform
  Scenario: A sign-out goes to the website that issued the sign-in, not the one the environment names
    Given a recording website on an address that is not this machine's loopback
    And a second recording website that issued the sign-in
    And a stored sign-in for "octo" issued by the second website
    When I run "ails logout" with "AILS_PLATFORM_URL" at that website
    Then the login exits 0
    And the second website received the revoke of the stored token
    And the website received no request
    And no sign-in is stored

  @e2e @regression
  @module:src/reporails_cli/interfaces/cli/login_flow.py @module:src/reporails_cli/core/platform/config/credentials.py
  @module:src/reporails_cli/core/platform/config/api_key.py
  @subsys_platform
  Scenario: A stored sign-in that records no website is not sent anywhere
    Given a recording website on an address that is not this machine's loopback
    And a stored sign-in for "octo" that records no website
    When I run "ails login" with "AILS_SERVER_URL" at that website
    Then the login output says "records no website"
    And the website received no request
    When I run "ails logout" with "AILS_PLATFORM_URL" at that website
    Then the login exits 0
    And the login output says "records no website"
    And the website received no request
    And no sign-in is stored

  @e2e @regression
  @module:src/reporails_cli/core/pipeline/server_gate.py @module:src/reporails_cli/core/platform/config/api_key.py
  @module:src/reporails_cli/interfaces/cli/check_flow.py
  @subsys_lint @subsys_platform
  Scenario: A check stops before sending a stored sign-in to another server
    Given a recording website on an address that is not this machine's loopback
    And a stored sign-in for "octo" issued by a website that is not that address
    And a git project with a lone CLAUDE.md
    When I run "ails check" in the project with "AILS_SERVER_URL" at that website
    Then the run exits 1
    And the output says "127.0.0.2"
    And the website received no request
    When I run "ails check -f json" in the project with "AILS_SERVER_URL" at that website
    Then the run exits 1
    And the stdout is a json error "credential_not_sent" saying "127.0.0.2"
    And the website received no request

  @e2e @regression
  @module:src/reporails_cli/core/pipeline/server_gate.py @module:src/reporails_cli/core/platform/config/api_key.py
  @subsys_lint @subsys_platform
  Scenario: A check stops before sending AILS_API_KEY to another server
    Given a recording website on an address that is not this machine's loopback
    And the environment holds an API key
    And a git project with a lone CLAUDE.md
    When I run "ails check" in the project with "AILS_SERVER_URL" at that website
    Then the run exits 1
    And the output says "127.0.0.2"
    And the output says "AILS_API_KEY"
    And the website received no request

  @e2e @regression
  @module:src/reporails_cli/core/pipeline/server_gate.py @module:src/reporails_cli/core/platform/config/api_key.py
  @subsys_lint @subsys_platform
  Scenario: A sign-in that records no website is asked to sign in again
    Given a recording website on an address that is not this machine's loopback
    And a stored sign-in for "octo" that records no website
    And a git project with a lone CLAUDE.md
    When I run "ails check" in the project with "AILS_SERVER_URL" at that website
    Then the run exits 1
    And the output says "ails login"
    And the website received no request

  @e2e @regression
  @module:src/reporails_cli/interfaces/cli/login_flow.py @module:src/reporails_cli/core/platform/config/credentials.py
  @subsys_platform
  Scenario: A sign-out reaches the website that issued the sign-in
    Given a recording website on an address that is not this machine's loopback
    And a stored sign-in for "octo" issued by that website
    When I run "ails logout" with "AILS_PLATFORM_URL" at that website
    Then the login exits 0
    And the website received the revoke of the stored token
    And no sign-in is stored
