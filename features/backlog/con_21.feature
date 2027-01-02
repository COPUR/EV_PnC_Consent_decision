@CON-21 @UC-EV-11 @EV-F11-05 @kaneo-backlog
Feature: [N-03] Mock Mobility Consent Service (FAPI 2.0, PAR, mTLS, SSF events) with v0.2 and roaming scopes
  As a national consent enabler integrator and roaming partner
  I want a Mock Mobility Consent Service supporting FAPI 2.0, PAR, mTLS certificate binding, SSF events, and v0.2 roaming scopes
  So that issued consent assertions and security event tokens verify cleanly against the published JWKS endpoint (T-NHS-08)

  @happy @T-NHS-08
  Scenario: Mock Mobility Consent Service issues FAPI 2.0 assertions verifiable via JWKS with v0.2 and roaming scopes
    Given the Mock Mobility Consent Service is enabled with PAR, mTLS, and SSF support
    When a client registers a Pushed Authorization Request (PAR) with PKCE S256, mTLS thumbprint, and v0.2 roaming scopes
    And exchanges the PAR request_uri with matching PKCE verifier and mTLS certificate thumbprint
    Then the service issues a signed FAPI 2.0 access token and consent assertion bound to the mTLS thumbprint
    And both the consent assertion and emitted SSF security event tokens verify cleanly against /fapi2/jwks.json

  @negative
  Scenario: Invalid or incomplete FAPI 2.0 input fails closed
    Given the Mock Mobility Consent Service is enabled
    When a client submits a PAR or token request with missing mTLS thumbprint, unsupported scope, non-S256 PKCE, wrong code_verifier, or tampered assertion
    Then the request is rejected with an explicit RFC 9457 error and no partial state is written

  @idempotency
  Scenario: Re-running PAR, token exchange, or SSF event emission with the same Idempotency-Key does not duplicate effects
    Given a client has already submitted a PAR request or SSF event with an Idempotency-Key
    When the same operation is replayed with the same Idempotency-Key and payload
    Then the original response is returned unchanged with no duplicate record created
    And replaying the same Idempotency-Key with a conflicting payload is rejected with 409 Conflict
