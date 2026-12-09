@subsys_xray
Feature: The x-ray Sources panel and right column list everything and describe one agent

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/sources.js @module:src/reporails_cli/bundled/xray/js/views.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js
  Scenario: Hiding a kind on the graph leaves the Sources list as it was
    Given the bundled page is served over the "view_panels" fixture view
    Then turning an eye off changes only the graph, never the Sources groups or their item counts

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/sources.js
  Scenario: Group headers show one usage figure and rows show a name and three facts
    Given the bundled page is served over the "view_panels" fixture view
    Then headers carry one used of total figure and a findings line only with findings, and rows say their facts

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/inspector.js
  Scenario: The right column shows one agent and its context adds up
    Given the bundled page is served over the "view_panels" fixture view
    Then the right column shows the main agent, then a selected subagent, and the context rows add up

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/peeks.js @module:src/reporails_cli/bundled/xray/js/components/inspector.js @module:src/reporails_cli/bundled/xray/js/api.js
  Scenario: A source and the peak context open their details
    Given the bundled page is served over the "view_panels" fixture view
    Then a source opens its text from the file route and the peak legend adds up to the whole

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/components/peeks.js
  Scenario: A selected subagent's pills open its task prompt and what it handed back
    Given the bundled page is served over the "view_panels" fixture view
    Then a selected subagent's down pill opens its task prompt and its up pill opens what it handed back

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js
  Scenario: A short subagent's two pills never cover one another
    Given the bundled page is served over the "view_panels" fixture view changed so the reviewer subagent ran for only four seconds
    Then a selected short subagent's down and up pills do not overlap and each opens its text

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/inspector.js @module:src/reporails_cli/bundled/xray/js/components/peeks.js
  Scenario: A failed subagent's Failed line opens the text its parent received
    Given the bundled page is served over the "view_panels" fixture view
    Then a failed subagent's Failed line opens the text its parent received

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/inspector.js @module:src/reporails_cli/bundled/xray/js/components/peeks.js
  Scenario: The main agent's cost shows the whole session
    Given the bundled page is served over the "view_sample" fixture view
    Then the main agent's cost tile and details list the session total, the subagents' share and the costliest subagents

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/peeks.js @module:src/reporails_cli/bundled/xray/js/format.js
  Scenario: Details word their numbers as they are measured
    Given the bundled page is served over the "view_sample" fixture view changed so the first subagent loaded CLAUDE.md late
    Then the details word the cache figures, the work size, the load time and the exact total as the numbers mean

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/peeks.js @module:src/reporails_cli/bundled/xray/js/format.js
  Scenario: Estimates that overshoot the exact total say so
    Given the bundled page is served over the "view_sample" fixture view changed so the main agent's estimates overshoot
    Then the peak details say the estimates overshoot and no percentage passes 100

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/sourcestable.js @module:src/reporails_cli/bundled/xray/js/components/inspector.js
  Scenario: Memory the transcript did not record is not called never loaded
    Given the bundled page is served over the "view_sample" fixture view changed so its memory was not recorded
    Then the Sources table says the memory files were not recorded in this session, not that they were never loaded
    And the subagent's Output line says its hand-back size is not known and shows no ratio

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/peeks.js
  Scenario: Unpriced replies are counted as replies
    Given the bundled page is served over the "view_fxpage" fixture view
    Then the session cost details count the replies that could not be priced as replies

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/sources.js @module:src/reporails_cli/bundled/xray/css/panels.css
  Scenario: A Sources row highlights on hover while its kind's eye is off
    Given the bundled page is served over the "view_sample" fixture view
    Then hovering a Sources row of a kind whose eye is off still highlights that row

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/inspector.js
  Scenario: A subagent with no replies never reads 0 of work
    Given the bundled page is served over the "view_sample" fixture view changed so the first subagent has no replies
    Then the subagent's Output line says the size of its work is not known and never reads 0 of work

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/sources.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/components/inspector.js @module:src/reporails_cli/bundled/xray/js/components/details.js
  Scenario: Hovering the graph or a Sources group changes nothing in the right column and a click shows the details
    Given the bundled page is served over the "view_sample" fixture view
    Then hovering spine items and groups changes nothing, and clicking a spine item opens its details

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/state.js @module:src/reporails_cli/bundled/xray/js/main.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js
  Scenario: A pinned source stays pinned across a view update until it is cleared
    Given the bundled page is served over the "view_sample" fixture view
    Then a source pinned on the graph stays pinned after the view changes and until it is cleared

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/sources.js @module:src/reporails_cli/bundled/xray/css/panels.css
  Scenario: Each group's eye toggle sits on the group's title line
    Given the bundled page is served over the "view_sample" fixture view
    Then every group's eye toggle lies within its title line, also with a second line under it

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/inspector.js @module:src/reporails_cli/bundled/xray/js/format.js
  Scenario: A subagent shows its cost and the main agent's session line is the sum of the agents
    Given the bundled page is served over the "view_sample" fixture view
    Then a subagent's cost tile shows dollars and the main tile's session figure is the sum of the agents

  @e2e @browser
  @module:src/reporails_cli/core/xray/cost.py @module:src/reporails_cli/interfaces/cli/xray_server.py @module:src/reporails_cli/bundled/xray/js/components/inspector.js @module:src/reporails_cli/bundled/xray/js/main.js
  @subsys_cli_ux
  Scenario: The real page opens a spine source on a click, keeps a pin while the session grows and shows each agent's cost
    Given a project with a session that loaded two of the project's instruction files, with a subagent
    When "ails xray --no-open" is started in the project
    Then the printed address is on 127.0.0.1
    And on the real page hovering changes nothing in the right column and a click on a spine source opens its details
    And on the real page a pin survives the session file growing and the page taking the new view
    And on the real page the subagent's cost tile shows dollars and the main tile's session line is main plus subagents

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/details.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/components/sources.js @module:src/reporails_cli/bundled/xray/js/components/inspector.js
  Scenario: The card or row whose details are open is marked as open and loses the mark when another opens
    Given the bundled page is served over the "view_panels" fixture view
    Then the card and the row that opened the details are marked open and the one opened before is not

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/sources.js @module:src/reporails_cli/bundled/xray/js/components/inspector.js @module:src/reporails_cli/bundled/xray/css/panels.css
  Scenario: A row whose details are open keeps its place and layout among the rows beside it
    Given the bundled page is served over the "view_panels" fixture view
    Then an opened Sources row and an opened In context row keep the layout of the rows beside them

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/components/calls.js @module:src/reporails_cli/bundled/xray/js/components/details.js
  Scenario: A station pill and a scrolled Tool calls row keep the open mark and the Tool calls strip never takes it
    Given the bundled page is served over the "view_sample" fixture view
    Then a station pill, and a Tool calls row scrolled away and back, stay marked open and the Tool calls strip never is

  @e2e @browser
  @module:src/reporails_cli/core/xray/graph/builtin.py @module:src/reporails_cli/core/xray/graph/in_context.py @module:src/reporails_cli/bundled/xray/js/components/inspector.js @module:src/reporails_cli/bundled/xray/js/components/sources.js @module:src/reporails_cli/bundled/xray/js/components/sourcestable.js
  Scenario: Each agent lists the items of its own context once, in the inspector only
    Given a project with a session whose requests carried every item of the coding agent's own context, with a subagent
    When "ails xray --no-open" is started in the project
    Then the printed address is on 127.0.0.1
    And each item of each agent's own context is listed once in the inspector and not in Sources or the Sources table

  @e2e @browser
  @module:src/reporails_cli/core/xray/graph/builtin.py @module:src/reporails_cli/interfaces/cli/xray_server.py @module:src/reporails_cli/bundled/xray/js/components/peeks.js
  @subsys_cli_ux
  Scenario: An own-context item opens the text its request recorded
    Given a project with a session whose requests carried every item of the coding agent's own context, with a subagent
    When "ails xray --no-open" is started in the project
    Then the printed address is on 127.0.0.1
    And each item opens the text its request recorded and the system prompt shows its sections

  @e2e @browser
  @module:src/reporails_cli/core/xray/graph/in_context.py @module:src/reporails_cli/bundled/xray/js/components/peeks.js
  Scenario: The other messages show only their own text and say what the source and hook rows count
    Given a project with a session whose other messages hold a source's note and a hook's note beside a message of their own
    When "ails xray --no-open" is started in the project
    Then the printed address is on 127.0.0.1
    And the other messages show only their own message and say what is counted in the rows of the source and the hook

  @e2e @browser
  @module:src/reporails_cli/core/xray/graph/builtin.py @module:src/reporails_cli/bundled/xray/js/components/peeks.js
  Scenario: Signed thinking says how many of its counted characters are readable
    Given a project with a session whose requests carried every item of the coding agent's own context, with a subagent
    When "ails xray --no-open" is started in the project
    Then the printed address is on 127.0.0.1
    And the thinking says how many of its counted characters are readable and shows no empty text

  @e2e @browser
  @module:src/reporails_cli/core/xray/graph/in_context.py @module:src/reporails_cli/bundled/xray/js/components/peeks.js @module:src/reporails_cli/bundled/xray/js/components/inspector.js
  Scenario: An item's size in the list is its size in the details
    Given a project with a session whose requests carried every item of the coding agent's own context, with a subagent
    When "ails xray --no-open" is started in the project
    Then the printed address is on 127.0.0.1
    And an item's size in the list is the size in its details

  @e2e @browser
  @module:src/reporails_cli/core/xray/graph/in_context.py @module:src/reporails_cli/core/xray/graph/composition.py @module:src/reporails_cli/bundled/xray/js/components/inspector.js
  Scenario: The own context is one collapsed group and the totals stay as they were
    Given a project with a session whose requests carried every item of the coding agent's own context, with a subagent
    When "ails xray --no-open" is started in the project
    Then the printed address is on 127.0.0.1
    And the group starts collapsed with one header, and the group and the rows still add up to the peak reply

  @e2e @browser
  @module:src/reporails_cli/core/xray/graph/builtin.py @module:src/reporails_cli/bundled/xray/js/components/peeks.js
  Scenario: A session with no recorded request describes each own-context item and calls its size an estimate
    Given a project with a session from an older Claude Code that did not record its requests, with a subagent
    When "ails xray --no-open" is started in the project
    Then the printed address is on 127.0.0.1
    And every own context item opens a description and says no request was recorded and the size is an estimate

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/inspector.js @module:src/reporails_cli/bundled/xray/css/panels.css
  Scenario: The own context row shows its whole name and carries a long basis label on its second line
    Given the served view sizes the own context from an earlier request, with a long basis label
    And the bundled page is served over the "view_panels" fixture view
    Then the own context row at 1280 and 1920 px shows its whole name and its second line holds the long basis label

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/inspector.js @module:src/reporails_cli/bundled/xray/css/panels.css
  Scenario: No in-context time and no short basis label is cut off on a session past a day
    Given the served view times its in-context rows like a session past a day, with a short own context basis label
    And the bundled page is served over the "view_panels" fixture view
    Then no in-context time and no short basis label is clipped at 1280 and 1920 px

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/header.js @module:src/reporails_cli/bundled/xray/css/panels.css
  Scenario: A header crumb too long for the header ends in an ellipsis
    Given the served view names its main agent with a name too long for the header
    And the bundled page is served over the "view_panels" fixture view
    Then the header crumb of the long agent name at 1280 px ends in an ellipsis

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/peeks.js @module:src/reporails_cli/bundled/xray/css/panels.css
  Scenario: Details values wrap at word boundaries and a long path wraps inside the panel
    Given the served view gives CLAUDE.md a long path of no spaces
    And the bundled page is served over the "view_panels" fixture view
    Then no word of a details value is split across lines and the long path wraps inside the panel
