package com.evpnc.consent.decision.audit;

import java.time.Instant;
import java.util.UUID;

/**
 * Immutable, SHA-256 hash-chained audit entry recording a PnC consent expiry boundary decision (CON-58).
 */
public record ExpiryAuditEntry(
        long sequence,
        UUID auditId,
        String tenantId,
        UUID grantId,
        String driverRef,
        String outcome,
        String reasonCode,
        Instant evaluatedAt,
        Instant expiresAt,
        String previousHash,
        String entryHash) {
}
