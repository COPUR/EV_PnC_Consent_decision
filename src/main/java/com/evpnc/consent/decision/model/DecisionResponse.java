package com.evpnc.consent.decision.model;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Fail-closed PDP decision response aligned with {@code decision.schema.json} and ADR-0010.
 */
public record DecisionResponse(
        UUID decisionId,
        String tenantId,
        String driverRef,
        String hubId,
        String purposeCode,
        Set<String> requestedDataCategories,
        DecisionOutcome outcome,
        DecisionReasonCode reasonCode,
        String reasonDetail,
        int ttlSeconds,
        boolean failClosed,
        boolean cacheHit,
        Instant evaluatedAt,
        Instant expiresAt,
        UUID grantId,
        UUID safeguardId,
        String policyVersion,
        String correlationId) {

    public DecisionResponse {
        requestedDataCategories = requestedDataCategories == null
                ? Set.of()
                : Set.copyOf(requestedDataCategories);
    }
}
