@CON-19 @kaneo-backlog @UC-EV-11 @EV-F11-03 @T-RC-16
Feature: [K-13] Pilot readiness: comprehension test with 20 drivers
  As the owner of the CON backlog
  I want driver consent notice comprehension tests across at least 20 drivers scored against an 80 percent threshold
  So that pilot readiness (T-RC-16) is objectively verified before enabling production roaming consent flows

  @happy
  Scenario: Driver comprehension test achieves at least 80 percent accuracy across 20 drivers
    Given 20 pseudonymous EV drivers completing the consent notice comprehension test on what is shared and with whom
    When the comprehension test results are submitted for tenant "tr-evpnc-emsp-01"
    Then the test run is recorded with at least 80 percent accuracy and gate status "PASSED"
    And the recorded evidence references "T-RC-16" and workflow "/con/consent-grant-revoke/consent-pilot-readiness/mvp-1/driver-comprehension-test/v01/record-comprehension-results"

  @threshold-fail
  Scenario: Driver comprehension test below 80 percent accuracy fails the pilot readiness gate
    Given 20 pseudonymous EV drivers scoring below 80 percent on what is shared and with whom
    When the comprehension test results are submitted for tenant "tr-evpnc-emsp-01"
    Then the test run is recorded with gate status "FAILED"

  @negative
  Scenario: Invalid or incomplete input for CON-19 fails closed
    Given a comprehension test submission with fewer than 20 drivers or missing required question categories
    When the comprehension test results are submitted for tenant "tr-evpnc-emsp-01"
    Then it is rejected with an explicit RFC 9457 error and no partial state is written

  @idempotency
  Scenario: Re-running CON-19 with the same Idempotency-Key does not duplicate effects
    Given a valid 20-driver comprehension test submission was already recorded with Idempotency-Key "con19-idem-001"
    When the same submission is replayed with Idempotency-Key "con19-idem-001"
    Then the original runId and result are returned unchanged and no duplicate record is created
