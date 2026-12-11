package com.evpnc.consent.decision.session;

/**
 * Lifecycle state of a consented EV charging session across pre-authorisation,
 * wallet capture, and decline compensation ({@code EV-J4-CAPTURE}).
 */
public enum SessionCaptureState {
    PRE_AUTHORIZED,
    CAPTURED,
    RELEASED,
    DENIED,
    CAP_EXCEEDED
}
