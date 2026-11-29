package com.evpnc.consent.decision.model;

import java.util.Set;

/**
 * Inbound REST payload for {@code POST /v1/decisions:evaluate}.
 */
public record DecisionEvaluationRequest(
        String driverRef,
        String hubId,
        String purposeCode,
        Set<String> requestedDataCategories,
        String correlationId) {
}
