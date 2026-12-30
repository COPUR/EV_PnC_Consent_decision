@CON-66 @UC-EV-04 @CON-FS-04 @CON-F12 @ba-mvp
Feature: PnC consent expiry boundary enforcement and charging denial audit
  As the owner operating the CON delivery stream
  I want PnC consent expiry boundary enforcement and charging denial audit
  So that Plug-and-Charge consent decision lifecycle, auditability, and policy enforcement

  @p0 @happy
  Scenario: Active PnC consent within validity window authorizes Plug-and-Charge session and records audit entry
    Given the CON service domain follows choreography reference "README.md"
    When a valid domain request for "CON-66" is processed
    Then the operation completes atomically and records an auditable outcome

  @p0 @negative
  Scenario: Expired PnC consent denies charging authorization fail-closed and writes immutable audit record
    Given a malformed or out-of-policy request for "CON-66"
    When the CON domain validates the request
    Then it fails closed with an explicit error and zero state corruption
