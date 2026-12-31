package com.evpnc.consent.decision.audit;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Immutable, hash-chained audit record capturing a single atomic PnC consent revocation.
 */
public record RevocationAuditEntry(
        UUID entryId,
        long sequence,
        UUID grantId,
        String tenantId,
        String driverRef,
        String hubId,
        String idempotencyKey,
        String reason,
        Instant revokedAt,
        String previousHash,
        String entryHash) {

    public RevocationAuditEntry {
        Objects.requireNonNull(entryId, "entryId must not be null");
        if (sequence <= 0) {
            throw new IllegalArgumentException("sequence must be positive");
        }
        Objects.requireNonNull(grantId, "grantId must not be null");
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        Objects.requireNonNull(driverRef, "driverRef must not be null");
        Objects.requireNonNull(hubId, "hubId must not be null");
        idempotencyKey = idempotencyKey == null ? "" : idempotencyKey;
        Objects.requireNonNull(reason, "reason must not be null");
        Objects.requireNonNull(revokedAt, "revokedAt must not be null");
        Objects.requireNonNull(previousHash, "previousHash must not be null");
        Objects.requireNonNull(entryHash, "entryHash must not be null");
    }
}
