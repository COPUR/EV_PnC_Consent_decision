package com.evpnc.consent.decision.model;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/**
 * Async audit event emitted to topic {@code ev.consent.decision-logged.v1} with CloudEvents headers.
 */
public record DecisionLoggedEvent(
        Map<String, String> headers,
        UUID eventId,
        String eventType,
        int eventVersion,
        String specVersion,
        Instant occurredAt,
        String source,
        UUID subject,
        String tenantId,
        String correlationId,
        String dataClassification,
        DecisionPayload payload) {

    public static final String TOPIC = "ev.consent.decision-logged.v1";
    public static final String CE_SOURCE = "urn:evpnc:service:consent-decision";
    public static final String SPEC_VERSION = "1.0";
    public static final String DATA_CLASSIFICATION = "pseudonymous";

    public static DecisionLoggedEvent fromDecision(DecisionResponse decision, String traceparent) {
        UUID eventId = UUID.randomUUID();
        String safeTraceparent = (traceparent != null && !traceparent.isBlank())
                ? traceparent.trim()
                : "00-00000000000000000000000000000001-0000000000000001-01";
        Map<String, String> ceHeaders = Map.of(
                "ce_id", eventId.toString(),
                "ce_specversion", SPEC_VERSION,
                "ce_type", TOPIC,
                "ce_source", CE_SOURCE,
                "ce_time", decision.evaluatedAt().toString(),
                "ce_subject", decision.decisionId().toString(),
                "traceparent", safeTraceparent,
                "correlationid", decision.correlationId(),
                "dataclass", DATA_CLASSIFICATION,
                "tenant_id", decision.tenantId());
        DecisionPayload body = new DecisionPayload(
                decision.decisionId(),
                decision.tenantId(),
                decision.driverRef(),
                decision.hubId(),
                decision.purposeCode(),
                decision.requestedDataCategories(),
                decision.outcome(),
                decision.reasonCode(),
                decision.reasonDetail(),
                decision.ttlSeconds(),
                decision.failClosed(),
                decision.grantId(),
                decision.safeguardId(),
                decision.policyVersion(),
                decision.evaluatedAt(),
                decision.expiresAt());
        return new DecisionLoggedEvent(
                ceHeaders,
                eventId,
                "DecisionLogged",
                1,
                SPEC_VERSION,
                decision.evaluatedAt(),
                CE_SOURCE,
                decision.decisionId(),
                decision.tenantId(),
                decision.correlationId(),
                DATA_CLASSIFICATION,
                body);
    }

    /**
     * Payload aligned with {@code DecisionLoggedPayload} in AsyncAPI 3.0.0.
     */
    public record DecisionPayload(
            UUID decisionId,
            String tenantId,
            String driverRef,
            String hubId,
            String purposeCode,
            java.util.Set<String> requestedDataCategories,
            DecisionOutcome outcome,
            DecisionReasonCode reasonCode,
            String reasonDetail,
            int ttlSeconds,
            boolean failClosed,
            UUID grantId,
            UUID safeguardId,
            String policyVersion,
            Instant evaluatedAt,
            Instant expiresAt) {
    }
}
