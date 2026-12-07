@subsys_xray
Feature: Instruction loads one hook caused draw as one group card on the x-ray canvas

  @e2e @page @browser
  @module:src/reporails_cli/core/xray/graph/spine.py @module:src/reporails_cli/core/xray/graph/build.py @module:src/reporails_cli/bundled/xray/js/components/loadgroups.js @module:src/reporails_cli/bundled/xray/js/components/canvas.js
  Scenario: A hook that forces a run of instruction loads is one card naming the hook, its files and its tokens
    Given a project whose session had a hook fire and four instruction loads follow within seconds, one file loaded three times
    When "ails xray --no-open" is started in the project
    Then the printed address is on 127.0.0.1
    And the view holds one group naming the hook with four loads of two files, the repeated file counted three times, and the station keeps none of those loads
    And the canvas draws one group card for the hook with its file count and tokens and opening it lists the loads with the repeated file once as times three
    And the same session where the hook fired silently names no hook and holds the same context and the same instruction-load tokens

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/css/canvas.css
  Scenario: A folded segment's compaction stripe keeps its one line of text inside the stripe at 1280 and 1920 pixels
    Given the bundled page is served over the "view_folds" fixture view
    Then every compaction stripe's text ends inside its stripe at 1280 and at 1920 pixels

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/components/canvas.js @module:src/reporails_cli/bundled/xray/js/components/compaction.js @module:src/reporails_cli/bundled/xray/js/components/loadgroups.js
  Scenario: Files a hook's group reloads after a compaction count as reloaded and stay drawn with the Hooks layer off
    Given the bundled page is served over a view where a hook's group of loads reloads the root files just after the compaction
    Then the group's card sits below the compaction stripe, the compaction lists as not loaded again only the file with no load, and the card stays with the Hooks layer off

  @e2e
  @module:src/reporails_cli/core/xray/graph/compaction_files.py @module:src/reporails_cli/core/xray/graph/spine.py
  Scenario: Files a SessionStart hook's group loads after a compaction, after the agent's first reply too, count as loaded again
    Given a project whose session compacted, its SessionStart hook fired and the root file loaded before the next reply and two nested files after it
    When "ails xray --no-open" is started in the project
    Then the printed address is on 127.0.0.1
    And the compaction names the root file and both nested files as loaded again and only the file with no load as not
