# Repos: COPUR/EV_PNC_payments (PaymentSagaService + NEW REST/PSP adapter, was GAP), COPUR/EV_PNC_invoicing (POST /v1/invoices/events/cdr, POST /v1/invoices/events/payment-captured, GET /v1/invoices/{paymentId}),
#        COPUR/EV_PNC_ocpi-emsp (PolicyHookPort), COPUR/EV_PnC_Consent_decision (PDP), COPUR/EV_PnC_Consent_testkit
# MVP-4 EV-J4-CAPTURE (v0.4): a consented session is captured and invoiced exactly once, or the pre-authorisation is released
# Topics: ev.consent.decision-logged.v1, ev.payment.payment-state-changed.v1, ev.invoice.invoice-state-changed.v1
# Builds on (must stay green): @mvp EV-J1, @mvp2 EV-J2-REVOKE (8/8), CON-P0 8/8, @mvp3 EV-J3-OUTBOX, regression manifests MVP-2 and MVP-3
# Kaneo: CON-39 (EV-J epic), CON-33, epic [MVP4-CON]
# LOCKED by the Engineering Lead (chmod 444 + orders/mvp4-CON.eval.sha256). Never edit; any diff = instant revert.
@mvp @mvp4 @EV-J4-CAPTURE @evpnc @UC-EV-04 @UC-EV-05 @UC-EV-08 @UC-EV-09
Feature: A charging session is captured and invoiced once, or the pre-authorisation is released
  As an EV driver with an eMSP contract
  I want every session billed exactly once and never billed when payment fails
  So that charging stays as easy as parking and I am never charged twice or for a failed payment

  Background:
    Given the "EVPNC" acceptance stack is running
    And driver "d-1" has contract "TR-EMS-C0001" with eMAID "TR*EMS*C0001*1"
    And driver "d-1" has granted consent for purpose "charging-authorisation"
    And driver "d-1" has a wallet spend cap of 1500.00 TRY per day

  @p0 @e2e @mvp-v0.4
  Scenario: Authorised session is captured and invoiced once
    Given the charge point has requested authorisation for eMAID "TR*EMS*C0001*1"
    When the session ends with CDR "CDR-1" of 32.5 kWh costing 390.00 TRY
    Then the authorisation decision is "ACCEPTED"
    And the emitted event "ev.payment.payment-state-changed.v1" has "state" set to "CAPTURED"
    And exactly one e-Arsiv invoice is issued for CDR "CDR-1"
    And the Operator UI shows payment "CAPTURED" for CDR "CDR-1"

  @p0 @e2e @mvp-v0.4
  Scenario: Failed capture releases the pre-authorisation
    Given the payment provider will decline the capture
    When the session ends with CDR "CDR-2" of 10.0 kWh costing 120.00 TRY
    Then the emitted event "ev.payment.payment-state-changed.v1" has "state" set to "RELEASED"
    And no e-Arsiv invoice is issued for CDR "CDR-2"
    And today's spend of driver "d-1" stays 0.00 TRY

  @p0 @regression @mvp-v0.4
  Scenario: A provider timeout followed by recovery captures exactly once
    Given the payment provider times out on the first capture attempt
    When the session ends with CDR "CDR-3" of 10.0 kWh costing 120.00 TRY and the provider recovers
    Then exactly one event "ev.payment.payment-state-changed.v1" with "state" set to "CAPTURED" is emitted for CDR "CDR-3"
    And exactly one e-Arsiv invoice is issued for CDR "CDR-3"

  @p0 @regression @mvp-v0.4
  Scenario: Duplicate CDR is billed only once
    Given CDR "CDR-1" has been billed
    When CDR "CDR-1" is received again
    Then exactly one event "ev.invoice.invoice-state-changed.v1" is emitted for "CDR-1"
    And the wallet of driver "d-1" is captured once for CDR "CDR-1"
