package com.evpnc.consent.decision.tenant;

import java.util.Optional;

/**
 * Persistence contract for per-eMSP tenant branding configurations ({@code CON-20}, {@code RC-TEN-002}).
 */
public interface TenantBrandingRepository extends AutoCloseable {

    /**
     * Atomically inserts or updates branding for a tenant, preserving {@code version} and
     * {@code updatedAt} when attributes are unchanged.
     */
    TenantBranding upsert(TenantBranding candidate);

    /**
     * Looks up branding by normalized tenant identifier.
     */
    Optional<TenantBranding> findByTenantId(String normalizedTenantId);

    /**
     * Returns the number of configured tenant branding records.
     */
    int count();

    /**
     * Clears in-memory test state; durable repositories reject bulk deletion fail-closed.
     */
    void clear();

    @Override
    default void close() {
    }
}
