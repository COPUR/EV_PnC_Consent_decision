@CON-63 @UC-EV-04 @CON-FS-04 @CON-F12 @ba-mvp
Feature: PnC consent revocation idempotency and immutable audit trail
  As the owner operating the CON delivery stream
  I want PnC consent revocation idempotency and immutable audit trail
  So that Plug-and-Charge consent decision lifecycle, auditability, and policy enforcement

  @p0 @happy
  Scenario: Driver revokes active PnC consent and downstream charging authorization stops immediately
    Given the CON service domain follows choreography reference "README.md"
    When a valid domain request for "CON-63" is processed
    Then the operation completes atomically and records an auditable outcome

  @p0 @negative
  Scenario: Revocation request for an already revoked consent returns idempotent rejection without corrupting audit ledger
    Given a malformed or out-of-policy request for "CON-63"
    When the CON domain validates the request
    Then it fails closed with an explicit error and zero state corruption
