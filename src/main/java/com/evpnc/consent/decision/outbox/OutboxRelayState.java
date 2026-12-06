package com.evpnc.consent.decision.outbox;

/**
 * Operational states of {@link OutboxRelayService}.
 */
public enum OutboxRelayState {
    RUNNING,
    PAUSED,
    RESTARTING,
    STOPPED
}
