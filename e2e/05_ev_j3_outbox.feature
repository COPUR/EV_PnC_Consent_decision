# Repos: COPUR/EV_PnC_Consent_registry (transactional outbox + Kafka relay), COPUR/EV_PnC_Consent_decision (PDP), COPUR/EV_PnC_Consent_testkit, COPUR/EV_PnC_Consent_infra
# MVP-3 EV-J3-OUTBOX (v0.3): consent events survive a broker outage; PDP decisions never depend on Kafka
# Topics: ev.consent.grant-changed.v1, ev.consent.decision-logged.v1, ev.consent.revocation-propagation.v1
# Builds on (must stay green): @mvp EV-J1 and @mvp2 EV-J2-REVOKE (8/8), CON-P0 8/8, registry+decision regression manifests
# Kaneo: CON-31 (CON-R8 outbox + relay), CON-40 context, epic [MVP3-CON]
# LOCKED by the Engineering Lead (chmod 444 + orders/mvp3-CON.eval.sha256). Never edit; any diff = instant revert.
@mvp @mvp3 @EV-J3-OUTBOX @evpnc @UC-EV-11
Feature: Consent events are delivered exactly once after a broker outage
  As an EV driver who revokes consent
  I want my revocation enforced at once and announced to every partner even if the event broker is down
  So that no partner keeps using my data and no change is lost or duplicated

  Background:
    Given the "EVPNC" acceptance stack is running
    And roaming partners "hubject,gireve" are subscribed to consent changes
    And driver "d-1" has granted consent for purpose "charging-authorisation"

  @p0 @e2e @mvp-v0.3
  Scenario: Revocation during a broker outage is enforced now and published after recovery
    Given the Kafka broker is unavailable to the registry
    When driver "d-1" revokes consent for purpose "charging-authorisation" in the Operator UI
    Then the Decision PDP evaluates "DENY" with reason "GRANT_REVOKED" for partners "hubject,gireve"
    And no event "ev.consent.grant-changed.v1" has been published yet
    And once the Kafka broker is available again exactly one event "ev.consent.grant-changed.v1" is published for the grant with "status" set to "REVOKED"
    And the revocation reaches partners "hubject,gireve" within 60 seconds

  @p0 @regression @mvp-v0.3
  Scenario: A relay restart in the middle of publishing does not duplicate events
    Given driver "d-1" has revoked consent for purpose "charging-authorisation"
    When the outbox relay is restarted while publishing
    Then exactly one event "ev.consent.grant-changed.v1" is published for the grant with "status" set to "REVOKED"
    And the outbox has no unpublished entries

  @p0 @regression @mvp-v0.3
  Scenario: Decision-logged events are buffered during the outage and delivered in order
    Given the Kafka broker is unavailable to the registry
    And the Decision PDP has evaluated consent for partners "hubject,gireve" twice
    When the Kafka broker becomes available again
    Then exactly two events "ev.consent.decision-logged.v1" are published in their original order
