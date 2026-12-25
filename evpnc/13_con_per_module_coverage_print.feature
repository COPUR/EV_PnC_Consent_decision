@CON-53 @EV-12 @EV-FS-12 @EV-F12-04 @mvp-1
Feature: CON Per-Module Line Coverage Print in CI
  As a Consent squad engineer
  I want CI to print per-module JaCoCo LINE coverage to the job log and GITHUB_STEP_SUMMARY
  And fail closed if any module falls below 85% or jacocoTestReport.xml is missing
  So that coverage regressions are immediately visible and blocked

  Scenario: Print per-module line coverage and enforce 85% minimum threshold in CI
    Given Gradle check has generated jacocoTestReport.xml with LINE counters
    When the coverage workflow "/con/coverage/per-module-coverage/mvp-1/print/v01/print-coverage" runs
    Then the module name and line coverage percentage are printed to the job log and GITHUB_STEP_SUMMARY
    And the step fails closed if any module is below 85.00% or the XML report is missing
