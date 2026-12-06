package com.evpnc.consent.decision.outbox;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.api.DecisionController;
import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

/** Authenticated operational REST endpoints for inspecting and controlling the decision outbox relay. */
@RestController @RequestMapping("/v1/outbox")
public class DecisionOutboxController {

    private static final String SERVICE = "decision";
    private final OutboxRelayService relayService;
    private final AsyncDecisionAuditSink auditSink;
    private final ObjectMapper objectMapper;

    @Autowired public DecisionOutboxController(
            OutboxRelayService relayService, AsyncDecisionAuditSink auditSink, ObjectMapper objectMapper) {
        this.relayService = Objects.requireNonNull(relayService, "relayService must not be null");
        this.auditSink = auditSink;
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
    }

    @GetMapping("/events") public ResponseEntity<List<OutboxEventResponse>> listEvents(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestParam(required = false) String topic, @RequestParam(required = false) String status,
            @RequestParam(required = false) String aggregateId, @RequestParam(required = false) String driverRef,
            @RequestParam(defaultValue = "50") int limit) {
        String norm = normalizeTenant(tenantId); List<OutboxStatus> statuses = parseStatuses(status);
        UUID agg = parseOptionalUuid(aggregateId); awaitAudit();
        return ResponseEntity.ok(relayService.listEvents(norm, topic, statuses, agg, driverRef, limit)
                .stream().map(OutboxEventResponse::from).toList());
    }

    @GetMapping("/status") public ResponseEntity<OutboxRelayStatusResponse> getStatus(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestParam(required = false) String driverRef, @RequestParam(required = false) String aggregateId) {
        String norm = normalizeTenant(tenantId); UUID agg = parseOptionalUuid(aggregateId); awaitAudit();
        return ResponseEntity.ok(toStatus(norm, relayService.currentState(),
                relayService.getStatusSummary(norm, agg, driverRef)));
    }

    @PostMapping("/relay/pause") public ResponseEntity<OutboxRelayStatusResponse> pauseRelay(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String t) { return toggleRelay(t, true); }
    @PostMapping("/relay/resume") public ResponseEntity<OutboxRelayStatusResponse> resumeRelay(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String t) { return toggleRelay(t, false); }
    private ResponseEntity<OutboxRelayStatusResponse> toggleRelay(String tenantId, boolean pause) {
        String norm = normalizeTenant(tenantId);
        return ResponseEntity.ok(toStatus(norm, pause ? relayService.pause() : relayService.resume(),
                relayService.getStatusSummary(norm, null, null)));
    }
    @PostMapping({"/relay/flush", "/relay/run-once"}) public ResponseEntity<OutboxFlushResponse> flushRelay(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestBody(required = false) String body) {
        String norm = normalizeTenant(tenantId); Object rawMax = parseJsonMap(body).get("maxEvents");
        Integer max = rawMax == null ? null : parseIntParam(rawMax); awaitAudit();
        OutboxRelayService.FlushResult r = relayService.flush(norm, max);
        return ResponseEntity.ok(new OutboxFlushResponse(SERVICE, relayService.currentState().name(),
                relayService.currentGeneration(), r.claimedCount(), r.publishedCount(), r.failedCount(),
                r.summary().unpublishedCount(), r.events().stream().map(OutboxEventResponse::from).toList()));
    }
    @PostMapping("/relay/restart") public ResponseEntity<OutboxRestartResponse> restartRelay(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestBody(required = false) String body) {
        String norm = normalizeTenant(tenantId); Object rawFlush = parseJsonMap(body).get("flushImmediately");
        boolean flushNow = rawFlush == null
                || (rawFlush instanceof Boolean b ? b : Boolean.parseBoolean(String.valueOf(rawFlush)));
        awaitAudit(); OutboxRelayService.RestartResult r = relayService.restart(norm, flushNow);
        return ResponseEntity.ok(new OutboxRestartResponse(SERVICE, r.relayState().name(), r.generation(),
                r.recoveredCount(), r.publishedCount(), r.summary().unpublishedCount(),
                r.events().stream().map(OutboxEventResponse::from).toList()));
    }

    private void awaitAudit() { if (auditSink != null) { auditSink.awaitPendingPersisted(Duration.ofSeconds(3)); } }
    private Map<?, ?> parseJsonMap(String body) {
        if (body == null || body.isBlank()) { return Map.of(); }
        try { Map<?, ?> p = objectMapper.readValue(body, Map.class); return p == null ? Map.of() : p; }
        catch (JacksonException ex) { throw badReq("INVALID_JSON", "Malformed JSON request body"); }
    }
    private static Integer parseIntParam(Object val) {
        if (val instanceof Number n) { return n.intValue(); }
        try { return Integer.parseInt(String.valueOf(val).trim()); }
        catch (NumberFormatException ex) { throw badReq("INVALID_PARAMETER", "maxEvents must be integer"); }
    }
    private static String normalizeTenant(String tenantId) {
        if (tenantId == null || tenantId.isBlank()) { throw badReq("TENANT_HEADER_BLANK", "X-Tenant-Id required"); }
        return tenantId.trim().toLowerCase(Locale.ROOT);
    }
    private static List<OutboxStatus> parseStatuses(String s) {
        try { return OutboxStatus.parseFilter(s); }
        catch (IllegalArgumentException ex) { throw badReq("INVALID_OUTBOX_STATUS", "Invalid status"); }
    }
    private static UUID parseOptionalUuid(String raw) {
        if (raw == null || raw.isBlank()) { return null; }
        try { return UUID.fromString(raw.trim()); }
        catch (IllegalArgumentException ex) { throw badReq("INVALID_UUID", "aggregateId must be UUID"); }
    }
    private static DecisionApiException badReq(String c, String m) {
        return new DecisionApiException(HttpStatus.BAD_REQUEST, c, m);
    }

    private OutboxRelayStatusResponse toStatus(
            String tenantId, OutboxRelayState state, OutboxRepository.OutboxStatusSummary s) {
        return new OutboxRelayStatusResponse(SERVICE, tenantId, state.name(), relayService.currentGeneration(),
                s.pendingCount(), s.inFlightCount(), s.failedCount(), s.deadLetterCount(),
                s.publishedCount(), s.unpublishedCount());
    }

    /** Serialized outbox event view returned by {@code GET /v1/outbox/events}. */
    public record OutboxEventResponse(UUID outboxId, long sequenceNo, String producerService, String tenantId,
            String driverRef, String aggregateType, UUID aggregateId, long aggregateVersion, UUID eventId,
            String eventType, String topic, String partitionKey, String correlationId, String status, int attempts,
            int maxAttempts, Instant nextAttemptAt, Instant claimedAt, Instant publishedAt, Integer kafkaPartition,
            Long kafkaOffset, String lastError, Instant createdAt, Instant updatedAt) {
        static OutboxEventResponse from(OutboxEvent e) {
            return new OutboxEventResponse(e.outboxId(), e.sequenceNo(), e.producerService(), e.tenantId(),
                    e.driverRef(), e.aggregateType(), e.aggregateId(), e.aggregateVersion(), e.eventId(),
                    e.eventType(), e.topic(), e.partitionKey(), e.correlationId(), e.status().name(),
                    e.attempts(), e.maxAttempts(), e.nextAttemptAt(), e.claimedAt(), e.publishedAt(),
                    e.kafkaPartition(), e.kafkaOffset(), e.lastError(), e.createdAt(), e.updatedAt());
        }
    }
    /** Aggregated relay status and backlog counters returned by {@code GET /v1/outbox/status}. */
    public record OutboxRelayStatusResponse(String service, String tenantId, String relayState, long generation,
            long pendingCount, long inFlightCount, long failedCount, long deadLetterCount, long publishedCount,
            long unpublishedCount) { }
    /** Response returned by {@code POST /v1/outbox/relay/flush} and {@code /run-once}. */
    public record OutboxFlushResponse(String service, String relayState, long generation, int claimedCount,
            int publishedCount, int failedCount, long unpublishedCount, List<OutboxEventResponse> events) { }
    /** Response returned by {@code POST /v1/outbox/relay/restart}. */
    public record OutboxRestartResponse(String service, String relayState, long generation, int recoveredCount,
            int publishedCount, long unpublishedCount, List<OutboxEventResponse> events) { }
}
