@subsys_xray
Feature: The x-ray graph draws agents right of the spine, what entered context left of it and hooks on it

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js
  Scenario: Agents sit right of the spine, one source node per source on the left, hooks on the spine
    Given the bundled page is served over the "view_sample" fixture view
    Then every agent card is right of the spine, every source node left of it, each source has one node at its first load and no legend is drawn

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js
  Scenario: An MCP server is one node with a round trip to every cluster of its calls
    Given the bundled page is served over the "view_sample" fixture view
    Then each MCP server is one node with as many round-trip edges as call clusters and its call count

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js
  Scenario: Hook firings stay on the spine and the side track is one path per tracked category
    Given the bundled page is served over the "view_p4" fixture view
    Then hook loads and stretches are stations on the spine and the side track draws one path per tracked category

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/views.js @module:src/reporails_cli/bundled/xray/js/components/sources.js
  Scenario: Hiding the agent kind removes every subagent card, group and arch and keeps the rest
    Given the bundled page is served over the "view_p1" fixture view
    Then hiding the agent kind leaves no subagent card, group or arch and the main agent, spine and source nodes stay

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js
  Scenario: A collapsed group holding the selected agent names it
    Given the bundled page is served over the "view_p1" fixture view
    Then a collapsed group holding the selected agent shows a solid border and its name instead of in parallel

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/rail.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js
  Scenario: The jump rail marks fan-outs, failures and the end, and a click scrolls the graph there
    Given the bundled page is served over the "view_p1" fixture view
    Then the rail holds one marker per fan-out group and failure run plus the end and clicking the end marker scrolls the graph to it

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/views.js
  Scenario: The vocabulary's spine flag decides which loads are stations on the spine
    Given the bundled page is served over the "view_sample" fixture view changed so memory loads stay on the spine and hook loads do not
    Then only the memory loads and the hook firings are stations on the spine

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/css/canvas.css
  Scenario: A file card keeps its size and time inside the card
    Given the bundled page is served over the "view_p4" fixture view
    Then every file card keeps its size and time line inside the card

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/calls.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js
  Scenario: The link to Tool calls opens the agent on screen
    Given the bundled page is served over the "view_sample" fixture view
    Then the link to Tool calls opens it for the agent on screen only

  @e2e @page @browser @regression
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js
  Scenario: File cards in both source columns stay clear of the tool tracks, their labels and the failure runs
    Given the bundled page is served over the "view_sample" fixture view changed so the main agent loaded eight more files in its first minute
    Then no file card overlaps the side track, its labels or the failure runs

  @e2e @page @browser @regression
  @module:src/reporails_cli/bundled/xray/js/components/rail.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/css/canvas.css
  Scenario: Rail markers and station dots keep a 24 pixel hit area when the graph is zoomed out to fit
    Given the bundled page is served over the "view_sample" fixture view changed so the adapter tracks eight tool categories
    Then every rail marker and station dot still measures at least 24 pixels each way with the graph zoomed out

  @e2e @page @browser @regression
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js @module:src/reporails_cli/bundled/xray/css/canvas.css
  Scenario: With eight tool categories tracked at 1280 px the graph stops at its smallest zoom and scrolls inside its own box
    Given the bundled page is served over the "view_sample" fixture view changed so the adapter tracks eight tool categories
    Then at 1280 px the graph is at its smallest zoom and scrolls sideways only inside its own box

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js
  Scenario: A no-activity stripe's label sits clear of the instruction cards and the tool lanes
    Given the bundled page is served over the "view_sample" fixture view changed so the main agent idled while subagents launched and eight more files loaded
    Then every no-activity label sits clear of the cards, pills, spine and side track in its stripe

  @e2e @page @browser @regression
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js
  Scenario: With no free slot a no-activity label shows no text and a failure label shows only its count, each with its full text on hover
    Given the bundled page is served over the "view_sample" fixture view changed so the main agent idled while subagents launched and eight more files loaded
    Then no label is cut mid-text, drawn over a card, or showing text that is not its own
    And at 1440 pixels the label "no activity · 3 min" shows no text
    And at 1440 pixels the label "npm test -- --runInBand ×9 · failed every time" shows only its short form

  @e2e @page @browser @regression
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js
  Scenario Outline: Two overlapping failure runs each keep a label of their own that touches neither a card nor the other label
    Given the bundled page is served over the "view_sample" fixture view changed so <change>
    Then the failure labels show text without overlapping each other or a card

    Examples:
      | change                                                                          |
      | a second failed run overlaps the first with the same command and count          |
      | a second failed run overlaps the first with the same command and another count  |

  @e2e @page @browser @regression
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js @module:src/reporails_cli/bundled/xray/css/canvas.css
  Scenario: At 1101 px with eight tool categories tracked the graph is at its smallest zoom without a vertical scrollbar
    Given the bundled page is served over the "view_sample" fixture view changed so the adapter tracks eight tool categories
    Then at 1101 px the graph is at its smallest zoom, has no vertical scrollbar and the page does not scroll sideways

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js
  Scenario: Every segment before the newest compaction is folded and the newest is open
    Given the bundled page is served over the "view_folds" fixture view
    Then the segments before the newest compaction are folded bands and the newest segment is drawn open

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/state.js
  Scenario: Picking an agent launched inside an earlier segment opens that segment
    Given the bundled page is served over the "view_folds" fixture view
    Then picking an agent launched in the first segment opens that segment and leaves the others folded

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js
  Scenario: A folded segment shows the view's loads, agents and context sizes
    Given the bundled page is served over the "view_folds" fixture view
    Then each folded segment shows the loads, agents and context before and after that the view holds

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/components/compaction.js
  Scenario: A folded segment's compaction stripe still lists the files that came back and the ones that did not
    Given the bundled page is served over the "view_folds" fixture view
    Then each stripe closing a folded segment lists the files that came back and the files that did not

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js
  Scenario: Opening a folded segment changes no number in the view and shortens nothing it holds
    Given the bundled page is served over the "view_folds" fixture view
    Then clicking a folded segment opens it, keeps every compaction's sizes and lengthens the canvas

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/components/calls.js @module:src/reporails_cli/bundled/xray/js/state.js
  Scenario: Picking a call inside an earlier segment opens that segment
    Given the bundled page is served over the "view_folds" fixture view
    Then picking a call that ran in the first segment opens that segment and leaves the others folded
