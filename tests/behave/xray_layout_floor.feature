@subsys_xray
Feature: The x-ray page keeps every text inside its box and every card clear of the lanes at any width

  Text that does not fit its box ends in an ellipsis or wraps between words, and no card covers another card or a tool lane.

  Background:
    Given the served view is dense: both source columns full, eight tracked tools, a long own context label and a long agent name
    And the bundled page is served over the "view_panels" fixture view

  @e2e @page @browser @regression
  @module:src/reporails_cli/bundled/xray/xray.css @module:src/reporails_cli/bundled/xray/css/canvas.css @module:src/reporails_cli/bundled/xray/css/panels.css @module:src/reporails_cli/bundled/xray/css/tables.css
  Scenario: A dense session at 1280 and 1920 px clips no text without an ellipsis, whatever details are open
    Then at 1280 and at 1920 px no text is clipped without an ellipsis, on the page or in any kind of details

  @e2e @page @browser @regression
  @module:src/reporails_cli/bundled/xray/js/components/inspector.js @module:src/reporails_cli/bundled/xray/css/panels.css
  Scenario: A dense session at 1280 and 1920 px leaves the own context row its name
    Then at 1280 and at 1920 px the own context row keeps its name, with at least its first word in full

  @e2e @page @browser @regression
  @module:src/reporails_cli/bundled/xray/js/components/details.js @module:src/reporails_cli/bundled/xray/js/components/peeks.js @module:src/reporails_cli/bundled/xray/css/panels.css
  Scenario: A dense session at 1280 and 1920 px breaks no word of the prose in any details
    Then at 1280 and at 1920 px no word of the prose in any kind of details is broken across lines

  @e2e @page @browser @regression
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/geometry.js @module:src/reporails_cli/bundled/xray/css/canvas.css
  Scenario: A dense session at 1280 and 1920 px draws no card over another card, a tool track or a label
    Then at 1280 and at 1920 px no card overlaps another card, a tool track or a label
