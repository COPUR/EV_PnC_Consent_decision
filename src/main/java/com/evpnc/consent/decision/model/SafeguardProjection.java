package com.evpnc.consent.decision.model;

import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;

/**
 * CQRS read-model projection for a KVKK Art. 9 cross-border safeguard (RC-SFG-001).
 */
public record SafeguardProjection(
        UUID safeguardId,
        String tenantId,
        long version,
        String hubId,
        String destinationCountry,
        String mechanism,
        SafeguardStatus status,
        String boardNotificationRef,
        Instant effectiveFrom,
        Instant expiresAt,
        Instant updatedAt) {

    public SafeguardProjection {
        Objects.requireNonNull(safeguardId, "safeguardId must not be null");
        tenantId = normalizeRequired(tenantId, "tenantId").toLowerCase(Locale.ROOT);
        if (version < 1) {
            throw new IllegalArgumentException("version must be >= 1");
        }
        hubId = normalizeRequired(hubId, "hubId").toLowerCase(Locale.ROOT);
        destinationCountry = normalizeRequired(destinationCountry, "destinationCountry").toUpperCase(Locale.ROOT);
        mechanism = normalizeRequired(mechanism, "mechanism").toUpperCase(Locale.ROOT);
        Objects.requireNonNull(status, "status must not be null");
        updatedAt = updatedAt != null ? updatedAt : Instant.now();
    }

    public boolean isValidAt(Instant instant) {
        if (status != SafeguardStatus.ACTIVE) {
            return false;
        }
        if (effectiveFrom != null && effectiveFrom.isAfter(instant)) {
            return false;
        }
        return expiresAt == null || expiresAt.isAfter(instant);
    }

    private static String normalizeRequired(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return value.trim();
    }
}
