package com.evpnc.consent.decision.audit;

import java.time.Instant;
import java.util.UUID;

/**
 * Immutable, hash-chained audit ledger entry recording a PnC consent revocation (CON-57).
 */
public record RevocationAuditEntry(
        long sequence,
        UUID auditId,
        String tenantId,
        UUID grantId,
        String driverRef,
        String reason,
        String idempotencyKey,
        Instant revokedAt,
        String previousHash,
        String entryHash) {
}
