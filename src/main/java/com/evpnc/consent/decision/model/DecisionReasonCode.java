package com.evpnc.consent.decision.model;

/**
 * Deterministic machine-readable reason codes emitted by the fail-closed PDP.
 */
public enum DecisionReasonCode {
    GRANT_AND_SAFEGUARD_VALID,
    NO_ACTIVE_GRANT,
    GRANT_REVOKED,
    GRANT_EXPIRED,
    PURPOSE_NOT_CONSENTED,
    DATA_CATEGORY_NOT_CONSENTED,
    NO_VALID_SAFEGUARD,
    SAFEGUARD_SUSPENDED,
    SAFEGUARD_EXPIRED,
    SAFEGUARD_REVOKED,
    TENANT_MISMATCH,
    STALE_CACHE_FAIL_CLOSED,
    PDP_UNAVAILABLE_FAIL_CLOSED
}
