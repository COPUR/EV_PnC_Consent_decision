package com.evpnc.consent.decision.audit;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Strictly append-only durable persistence port for tenant-scoped SHA-256 hash-chained
 * PnC consent revocation audit records. Kept separate from grant persistence so grant writers
 * cannot rewrite or delete historical audit entries.
 */
public interface RevocationAuditStore extends AutoCloseable {

    RevocationAuditEntry append(
            UUID grantId,
            String tenantId,
            String driverRef,
            String hubId,
            String idempotencyKey,
            String reason,
            Instant revokedAt);

    List<RevocationAuditEntry> findByTenant(String tenantId);

    List<RevocationAuditEntry> findByTenantAndGrant(String tenantId, UUID grantId);

    @Override
    void close();
}
