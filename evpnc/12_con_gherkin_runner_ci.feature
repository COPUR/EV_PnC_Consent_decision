@CON-52 @EV-12 @EV-FS-12 @EV-F12-03 @mvp-1
Feature: CON Gherkin Cucumber JVM runner in CI
  As a Consent squad engineer
  I want all CON Gherkin feature files to execute via Cucumber JVM in Gradle check
  So that every BDD scenario is verified continuously in CI without dry-run shortcuts

  Scenario: Cucumber JVM executes CON Gherkin features in CI without dry-run
    Given the CON Cucumber JVM runner is configured for all EV-PnC Consent features
    When the CI workflow "/con/bdd-regression/gherkin-runner/mvp-1/ci-runner/v01/run-cucumber" runs
    Then all CON Gherkin scenarios pass with exit code 0
