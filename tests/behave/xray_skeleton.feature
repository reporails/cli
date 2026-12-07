@subsys_xray
Feature: The x-ray page's first open shows a loading skeleton of its layout, and gives it up for content or a notice

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/index.html @module:src/reporails_cli/bundled/xray/js/main.js @module:src/reporails_cli/bundled/xray/css/canvas.css
  Scenario: Until the first view lands the page shows the graph layout as a skeleton, then the real graph
    Given the bundled page is served over the "view_sample" fixture view
    Then with the first view held back the first paint is the graph layout as a skeleton, and once it lands no skeleton remains and the top card is drawn

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/main.js @module:src/reporails_cli/bundled/xray/js/api.js
  Scenario: A server that answers 409 leaves the notice and no skeleton
    Given the bundled page is served over the "view_sample" fixture view
    Then a view answered with 409 shows the notice text and no skeleton

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/js/main.js @module:src/reporails_cli/bundled/xray/js/api.js
  Scenario: A server that does not answer leaves the notice and no skeleton
    Given the bundled page is served over the "view_sample" fixture view
    Then a view that is never answered shows the notice text and no skeleton

  @e2e @page @browser
  @module:src/reporails_cli/bundled/xray/xray.css @module:src/reporails_cli/bundled/xray/css/canvas.css
  Scenario: Reduced motion stops the skeleton's shimmer
    Given the bundled page is served over the "view_sample" fixture view
    Then under reduced motion the skeleton has no running animation
