@subsys_xray
Feature: The x-ray page works by keyboard, keeps its focus, and stays readable to every user

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/focus.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js
  Scenario: Focus stays on a canvas source node through hover and focus redraws
    Given the bundled page is served over the "view_sample" fixture view
    Then tabbing onto a canvas source node keeps focus on it after the canvas redraws for hover and focus

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/focus.js @module:src/reporails_cli/bundled/xray/js/components/sources.js
  Scenario: Pressing Enter on an eye toggle or a group header keeps focus on it
    Given the bundled page is served over the "view_sample" fixture view
    Then Enter on an eye toggle and on a group header keeps focus on that control

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/components/compaction.js @module:src/reporails_cli/bundled/xray/js/components/details.js @module:src/reporails_cli/bundled/xray/js/focus.js
  Scenario: A compaction stripe opens its details from the keyboard and Escape gives focus back to it
    Given the bundled page is served over the "view_sample" fixture view
    Then Enter on a compaction stripe opens its details window with one click and Escape returns focus to the stripe

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/css/canvas.css
  Scenario: A compaction stripe leaves the time labels, stretch bars and Tool calls link under it reachable
    Given the bundled page is served over the "view_sample" fixture view
    Then a time label, a stretch bar and the Tool calls link inside a compaction stripe's band still receive the pointer

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/details.js @module:src/reporails_cli/bundled/xray/css/panels.css
  Scenario: A details window taller than the screen keeps its top bar on screen at the end of the page
    Given the bundled page is served over the "view_sample" fixture view
    Then a details window taller than the screen opened at the end of the page keeps its top bar on screen

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/details.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/focus.js
  Scenario: Details opened from a canvas node make the canvas inert and give focus back to that node
    Given the bundled page is served over the "view_sample" fixture view
    Then Enter on a canvas source node opens details with one click, the canvas is inert, and Escape returns focus to that node

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/nodes/agent.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js
  Scenario: Space selects an agent card whose name carries its summary
    Given the bundled page is served over the "view_sample" fixture view
    Then Space on an agent card selects it and its accessible name carries its slot summary

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/calls.js @module:src/reporails_cli/bundled/xray/js/components/vlist.js
  Scenario: The Tool calls table is a grid the arrow keys walk
    Given the bundled page is served over the "view_sample" fixture view
    Then the Tool calls table is a grid with row counts and indexes, arrow keys walk its rows across window swaps, and its summary is written only on change

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/xray.css @module:src/reporails_cli/bundled/xray/css/canvas.css @module:src/reporails_cli/bundled/xray/css/panels.css @module:src/reporails_cli/bundled/xray/css/tables.css
  Scenario: Every visible text keeps 4.5 to 1 contrast on chips and on dimmed cards and nodes
    Given the bundled page is served over the "view_sample" fixture view
    Then no visible text on the Graph, Tool calls and Sources tabs falls under 4.5 to 1 contrast in plain, selected and dimmed states

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/xray.css @module:src/reporails_cli/bundled/xray/css/canvas.css @module:src/reporails_cli/bundled/xray/css/panels.css
  Scenario: Control borders and the selected indicator reach 3 to 1
    Given the bundled page is served over the "view_sample" fixture view
    Then segment and session switcher borders and the selected tab and segment indicators reach 3 to 1
    And a loaded slot chip's fill reaches 3 to 1 on its card and a chip with nothing loaded has no fill

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js @module:src/reporails_cli/bundled/xray/css/canvas.css
  Scenario: At 580 pixels of graph column the canvas text still renders at 10.5 pixels
    Given the bundled page is served over the "view_sample" fixture view
    Then at a 580 pixel graph column every canvas text renders at least 10.5 pixels

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/rail.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/css/canvas.css
  Scenario: Rail markers and station dots have a 24 pixel hit area
    Given the bundled page is served over the "view_sample" fixture view
    Then every rail marker and station dot measures at least 24 pixels each way

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/xray.css @module:src/reporails_cli/bundled/xray/css/panels.css
  Scenario: At 700 pixels the page is one column and does not scroll sideways
    Given the bundled page is served over the "view_sample" fixture view
    Then at 700 pixels the page has one column and no sideways scroll

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/focus.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js
  Scenario: Focus on a source whose id holds a line break survives a redraw
    Given the bundled page is served over the "view_sample" fixture view changed so a source id holds a line break
    Then focus on a canvas source node whose id holds a line break survives the redraw

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/focus.js
  Scenario: A folded segment opens from the keyboard
    Given the bundled page is served over the "view_folds" fixture view
    Then Enter on a folded segment's band opens that segment and the open segment offers a control to fold it again
