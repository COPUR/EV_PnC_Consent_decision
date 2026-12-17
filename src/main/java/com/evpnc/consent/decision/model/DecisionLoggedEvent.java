package com.evpnc.consent.decision.model;

import com.evpnc.consent.decision.outbox.DeterministicEventId;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/** Async audit event emitted to topic {@code ev.consent.decision-logged.v1} with CloudEvents headers. */
public record DecisionLoggedEvent(
        Map<String, String> headers, UUID eventId, String eventType, int eventVersion, String specVersion,
        Instant occurredAt, String source, UUID subject, String tenantId, String correlationId,
        String dataClassification, DecisionPayload payload, Long sequenceNo) {

    public static final String TOPIC = "ev.consent.decision-logged.v1";
    public static final String CE_SOURCE = "urn:evpnc:service:consent-decision";
    public static final String SPEC_VERSION = "1.0";
    public static final String DATA_CLASSIFICATION = "pseudonymous";
    private static final SecureRandom TRACE_RNG = new SecureRandom();
    private static final String ZERO_TRACE_ID = "00000000000000000000000000000000";

    public DecisionLoggedEvent(
            Map<String, String> headers, UUID eventId, String eventType, int eventVersion, String specVersion,
            Instant occurredAt, String source, UUID subject, String tenantId, String correlationId,
            String dataClassification, DecisionPayload payload) {
        this(headers, eventId, eventType, eventVersion, specVersion, occurredAt, source,
                subject, tenantId, correlationId, dataClassification, payload, null);
    }

    public static DecisionLoggedEvent fromDecision(DecisionResponse d, String traceparent) {
        String legacyMandate = d.grantId() != null ? "mnd-" + d.grantId().toString().substring(0, 8) : "none";
        return buildEvent(d, traceparent, legacyMandate);
    }

    public static DecisionLoggedEvent fromDecision(
            DecisionResponse d, String traceparent, String explicitMandateId) {
        String mandateId = resolveMandateId(explicitMandateId, d);
        return buildEvent(d, traceparent, mandateId);
    }

    private static DecisionLoggedEvent buildEvent(
            DecisionResponse d, String traceparent, String mandateId) {
        UUID eventId = DeterministicEventId.forDecisionLogged(d.tenantId(), d.decisionId());
        String safeTp = resolveTraceparent(traceparent);
        Map<String, String> ceHeaders = new LinkedHashMap<>();
        ceHeaders.put("ce_id", eventId.toString());
        ceHeaders.put("ce_specversion", SPEC_VERSION);
        ceHeaders.put("ce_type", TOPIC);
        ceHeaders.put("ce_source", CE_SOURCE);
        ceHeaders.put("ce_time", d.evaluatedAt().toString());
        ceHeaders.put("ce_subject", d.decisionId().toString());
        ceHeaders.put("traceparent", safeTp);
        ceHeaders.put("correlationid", d.correlationId());
        if (mandateId != null && !mandateId.isBlank()) {
            ceHeaders.put("mandateid", mandateId);
        }
        ceHeaders.put("dataclass", DATA_CLASSIFICATION);
        ceHeaders.put("tenant_id", d.tenantId());
        DecisionPayload body = new DecisionPayload(
                d.decisionId(), d.tenantId(), d.driverRef(), d.hubId(), d.purposeCode(),
                d.requestedDataCategories(), d.outcome(), d.reasonCode(), d.reasonDetail(), d.ttlSeconds(),
                d.failClosed(), d.grantId(), d.safeguardId(), d.policyVersion(), d.evaluatedAt(), d.expiresAt());
        return new DecisionLoggedEvent(Map.copyOf(ceHeaders), eventId, "DecisionLogged", 1, SPEC_VERSION,
                d.evaluatedAt(), CE_SOURCE, d.decisionId(), d.tenantId(), d.correlationId(),
                DATA_CLASSIFICATION, body, null);
    }

    private static String resolveMandateId(String explicitMandateId, DecisionResponse d) {
        if (explicitMandateId != null && !explicitMandateId.isBlank()) {
            return explicitMandateId.trim();
        }
        return d.grantId() != null ? "mnd-" + d.grantId().toString().substring(0, 8) : null;
    }

    private static String resolveTraceparent(String traceparent) {
        if (traceparent != null && !traceparent.isBlank() && !traceparent.contains(ZERO_TRACE_ID)) {
            return traceparent.trim();
        }
        byte[] trace = new byte[16], span = new byte[8];
        TRACE_RNG.nextBytes(trace); TRACE_RNG.nextBytes(span);
        trace[0] = (byte) (trace[0] | 0x01); span[0] = (byte) (span[0] | 0x01);
        return "00-" + java.util.HexFormat.of().formatHex(trace) + "-" + java.util.HexFormat.of().formatHex(span)
                + "-01";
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
