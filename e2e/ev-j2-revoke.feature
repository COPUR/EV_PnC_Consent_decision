@mvp2 @EV-J2-REVOKE @UC-EV-11
Feature: EV-J2-REVOKE Consent revocation, multi-partner denial, and SLA escalation
  As an EV driver
  I want revoking my consent in the app to deny every roaming partner within the SLA and escalate any missed partner
  So that no roaming partner can continue charging authorization after I withdraw consent

  Scenario: Driver revokes consent in the UI and every roaming partner is denied while missed partner is escalated and retried
    Given the EVPNC stack is running with roaming partners "hubject,gireve"
    And driver "d-1" signs into the Operator Console with a valid OIDC Bearer JWT
    When driver "d-1" grants consent for purpose "CHARGING-AUTHORISATION" across "hubject,gireve"
    Then Decision PDP allows both "hubject" and "gireve" before revocation
    When driver "d-1" revokes consent in the Operator Console UI
    Then Decision PDP denies both "hubject" and "gireve" with reason "GRANT_REVOKED" within the SLA
    And partner "hubject" acknowledges revocation as "DELIVERED" within SLA
    And missed partner "gireve" fails closed, is retried, and transitions to "ESCALATED"
