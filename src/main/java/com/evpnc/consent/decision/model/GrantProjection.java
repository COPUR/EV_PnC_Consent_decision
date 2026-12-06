package com.evpnc.consent.decision.model;

import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * CQRS read-model projection for a roaming consent grant ingested from {@code ev.consent.grant-changed.v1}.
 */
public record GrantProjection(
        UUID grantId,
        String tenantId,
        long version,
        String driverRef,
        String hubId,
        Set<String> purposes,
        Set<String> dataCategories,
        GrantStatus status,
        UUID safeguardId,
        Instant grantedAt,
        Instant expiresAt,
        Instant revokedAt,
        Instant updatedAt) {

    public GrantProjection {
        Objects.requireNonNull(grantId, "grantId must not be null");
        tenantId = normalizeRequired(tenantId, "tenantId").toLowerCase(Locale.ROOT);
        if (version < 1) {
            throw new IllegalArgumentException("version must be >= 1");
        }
        driverRef = normalizeRequired(driverRef, "driverRef");
        hubId = normalizeRequired(hubId, "hubId").toLowerCase(Locale.ROOT);
        purposes = normalizeSet(purposes, "purposes");
        dataCategories = normalizeSet(dataCategories, "dataCategories");
        Objects.requireNonNull(status, "status must not be null");
        updatedAt = updatedAt != null ? updatedAt : Instant.now();
        if (status == GrantStatus.REVOKED && revokedAt == null) {
            revokedAt = updatedAt;
        }
    }

    public boolean isExpiredAt(Instant instant) {
        return expiresAt != null && !expiresAt.isAfter(instant);
    }

    private static String normalizeRequired(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
        return value.trim();
    }

    private static Set<String> normalizeSet(Set<String> raw, String field) {
        if (raw == null || raw.isEmpty()) {
            throw new IllegalArgumentException(field + " must not be empty");
        }
        return raw.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(s -> s.toUpperCase(Locale.ROOT))
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }
}
