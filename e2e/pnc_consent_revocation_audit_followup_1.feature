@CON-88 @UC-EV-04 @CON-FS-04 @CON-F12 @ba-mvp
Feature: PnC consent revocation idempotency and immutable audit trail: idempotency (follow-up 1)
  As the owner operating the CON delivery stream
  I want PnC consent revocation idempotency and immutable audit trail: idempotency (follow-up 1)
  So that Plug-and-Charge consent decision lifecycle, auditability, and policy enforcement

  @p0 @happy
  Scenario: The service provides idempotent handling of repeated requests for PnC consent revocation idempotency and immutable audit trail
    Given the CON service domain follows choreography reference "README.md"
    And an active PnC consent grant exists for tenant "tr-evpnc-emsp-01" and driver "drv_con88_happy"
    When a valid domain request for "CON-88" revokes the grant with idempotency key "idem-con88-001"
    And the identical revocation request with idempotency key "idem-con88-001" is replayed
    Then the operation completes atomically and subsequent PDP evaluations return DENY with reason "GRANT_REVOKED"
    And the replay returns the exact original revocation response with idempotentReplay true
    And the immutable audit ledger records exactly one valid hash-chained entry for the grant

  @p0 @negative
  Scenario: Revocation request for an already revoked consent returns idempotent rejection without corrupting audit ledger
    Given a PnC consent grant has already been revoked for tenant "tr-evpnc-emsp-01" and driver "drv_con88_neg"
    When a malformed or out-of-policy request for "CON-88" is submitted with a new idempotency key or conflicting payload
    Then the CON domain fails closed with 409 "GRANT_ALREADY_REVOKED" and zero audit ledger corruption
    And reusing an idempotency key with a conflicting revocation payload fails closed with 409 "IDEMPOTENCY_KEY_CONFLICT"
    And malformed, unknown, or cross-tenant revocation requests fail closed with zero state corruption
