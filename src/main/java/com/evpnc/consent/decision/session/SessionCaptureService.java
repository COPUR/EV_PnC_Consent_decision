package com.evpnc.consent.decision.session;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionResponse;
import com.evpnc.consent.decision.outbox.DeterministicEventId;
import com.evpnc.consent.decision.outbox.OutboxEvent;
import com.evpnc.consent.decision.outbox.OutboxRepository;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.service.ConsentDecisionService;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;

/**
 * Coordinates consented charging session pre-authorisation, wallet capture,
 * decline compensation (pre-auth release with zero invoice), and idempotent
 * duplicate-CDR / timeout protection ({@code EV-J4-CAPTURE}).
 */
@Service
public class SessionCaptureService {

    public static final String TOPIC_SESSION_CAPTURE = "ev.consent.session-capture.v1";
    public static final String EVENT_SESSION_CAPTURED = "com.evpnc.consent.session.captured.v1";
    public static final String EVENT_SESSION_RELEASED = "com.evpnc.consent.session.preauth-released.v1";

    private static final Logger log = LoggerFactory.getLogger(SessionCaptureService.class);

    private final PostgresRedisConsentStore consentStore;
    private final ConsentDecisionService decisionService;
    private final OutboxRepository outboxRepository;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    private final Map<UUID, SessionCaptureRecord> sessionsById = new ConcurrentHashMap<>();
    private final Map<String, PreAuthEntry> preAuthByIdempotencyKey = new ConcurrentHashMap<>();
    private final Map<String, UUID> sessionIdByCdrKey = new ConcurrentHashMap<>();
    private final Map<String, UUID> sessionIdByCaptureIdempotencyKey = new ConcurrentHashMap<>();

    @Autowired
    public SessionCaptureService(
            PostgresRedisConsentStore consentStore,
            ConsentDecisionService decisionService,
            OutboxRepository outboxRepository,
            ObjectMapper objectMapper,
            Clock clock) {
        this.consentStore = Objects.requireNonNull(consentStore, "consentStore must not be null");
        this.decisionService = Objects.requireNonNull(decisionService, "decisionService must not be null");
        this.outboxRepository = outboxRepository;
        this.objectMapper = objectMapper != null ? objectMapper : new ObjectMapper();
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public synchronized SettlementResult preAuthorize(PreAuthCommand cmd) {
        Objects.requireNonNull(cmd, "cmd must not be null");
        String tenantId = normalizeTenant(cmd.tenantId());
        if (cmd.driverRef() == null || cmd.driverRef().isBlank()) {
            throw badReq("INVALID_SESSION_REQUEST", "driverRef is required");
        }
        if (cmd.amountMinor() <= 0L) {
            throw badReq("INVALID_AMOUNT", "amountMinor must be greater than zero");
        }
        String driverRef = cmd.driverRef().trim();
        String hubId = defaultText(cmd.hubId(), "hubject").toLowerCase(Locale.ROOT);
        String purposeCode = defaultText(cmd.purposeCode(), "CHARGING_AUTHORISATION")
                .toUpperCase(Locale.ROOT);
        Set<String> categories = (cmd.requestedDataCategories() == null
                || cmd.requestedDataCategories().isEmpty())
                ? Set.of("EMAID_CONTRACT_REF")
                : cmd.requestedDataCategories();
        String emaid = defaultText(cmd.emaid(), "TR*EMS*C0001*1");
        String currency = defaultText(cmd.currency(), "TRY").toUpperCase(Locale.ROOT);
        String idemKey = normalizeOptionalKey(cmd.idempotencyKey());
        String fingerprint = driverRef + "|" + hubId + "|" + purposeCode + "|" + cmd.amountMinor() + "|" + currency;

        if (idemKey != null) {
            String scopedKey = tenantId + ":" + idemKey;
            PreAuthEntry existing = preAuthByIdempotencyKey.get(scopedKey);
            if (existing != null) {
                if (!existing.fingerprint().equals(fingerprint)) {
                    throw new DecisionApiException(
                            HttpStatus.CONFLICT,
                            "IDEMPOTENCY_KEY_CONFLICT",
                            "Idempotency-Key already used with a different pre-authorisation payload");
                }
                SessionCaptureRecord current = sessionsById.getOrDefault(existing.sessionId(), existing.record());
                return new SettlementResult(current, true);
            }
        }

        String correlationId = defaultText(cmd.correlationId(),
                "corr-preauth-" + UUID.randomUUID().toString().substring(0, 8));
        DecisionResponse decision = decisionService.evaluate(new ConsentDecisionService.EvaluateCommand(
                tenantId,
                driverRef,
                hubId,
                purposeCode,
                categories,
                correlationId,
                cmd.traceparent()));

        UUID sessionId = UUID.randomUUID();
        Instant now = clock.instant();
        SessionCaptureState state = SessionCaptureState.DENIED;
        long preAuthAmount = 0L;
        String receiptJws = "";

        if (decision.outcome() == DecisionOutcome.ALLOW) {
            boolean capOk = consentStore.tryDebitSpendCap(tenantId, driverRef, cmd.amountMinor());
            if (capOk) {
                state = SessionCaptureState.PRE_AUTHORIZED;
                preAuthAmount = cmd.amountMinor();
            } else {
                state = SessionCaptureState.CAP_EXCEEDED;
            }
            if (decision.grantId() != null) {
                receiptJws = consentStore.findGrant(decision.grantId())
                        .map(PostgresRedisConsentStore.GrantRecord::receiptJws)
                        .orElse("");
            }
        }

        SessionCaptureRecord record = new SessionCaptureRecord(
                sessionId,
                tenantId,
                decision.grantId(),
                decision.decisionId(),
                decision.outcome().name(),
                decision.reasonCode().name(),
                driverRef,
                hubId,
                emaid,
                currency,
                preAuthAmount,
                0L,
                0L,
                state,
                null,
                null,
                0,
                receiptJws,
                null,
                correlationId,
                now,
                now);

        if (decision.grantId() != null) {
            consentStore.saveSession(
                    sessionId,
                    tenantId,
                    decision.grantId(),
                    decision.decisionId(),
                    driverRef,
                    emaid,
                    preAuthAmount,
                    currency,
                    state.name(),
                    now);
        }
        sessionsById.put(sessionId, record);
        if (idemKey != null) {
            preAuthByIdempotencyKey.put(tenantId + ":" + idemKey,
                    new PreAuthEntry(sessionId, fingerprint, record));
        }
        return new SettlementResult(record, false);
    }

    public synchronized SettlementResult captureOrCompensate(CaptureCommand cmd) {
        Objects.requireNonNull(cmd, "cmd must not be null");
        String tenantId = normalizeTenant(cmd.tenantId());
        if (cmd.sessionId() == null) {
            throw badReq("INVALID_SESSION_ID", "sessionId is required");
        }
        if (cmd.cdrId() == null || cmd.cdrId().isBlank()) {
            throw badReq("CDR_ID_REQUIRED", "cdrId is required for session capture settlement");
        }
        if (cmd.capturedAmountMinor() < 0L) {
            throw badReq("INVALID_AMOUNT", "capturedAmountMinor must not be negative");
        }
        String cdrId = cmd.cdrId().trim();
        String cdrKey = tenantId + ":" + cdrId;
        String idemKey = normalizeOptionalKey(cmd.idempotencyKey());
        String scopedIdemKey = idemKey == null ? null : tenantId + ":" + idemKey;

        // 1. Duplicate CDR or retried Idempotency-Key never double-bills or issues a second invoice.
        UUID existingByCdr = sessionIdByCdrKey.get(cdrKey);
        if (existingByCdr != null) {
            SessionCaptureRecord settled = sessionsById.get(existingByCdr);
            if (settled != null) {
                return new SettlementResult(settled, true);
            }
        }
        if (scopedIdemKey != null) {
            UUID existingByIdem = sessionIdByCaptureIdempotencyKey.get(scopedIdemKey);
            if (existingByIdem != null) {
                SessionCaptureRecord settled = sessionsById.get(existingByIdem);
                if (settled != null) {
                    return new SettlementResult(settled, true);
                }
            }
        }

        SessionCaptureRecord session = requireOwnedSession(tenantId, cmd.sessionId());
        String outcome = defaultText(cmd.providerOutcome(), "CAPTURED").toUpperCase(Locale.ROOT);
        String correlationId = defaultText(cmd.correlationId(),
                "corr-cap-" + UUID.randomUUID().toString().substring(0, 8));

        if (session.state() == SessionCaptureState.CAPTURED) {
            if (cdrId.equals(session.cdrId())) {
                return new SettlementResult(session, true);
            }
            throw new DecisionApiException(
                    HttpStatus.CONFLICT,
                    "SESSION_ALREADY_CAPTURED",
                    "Session has already been captured under a different CDR");
        }
        if (session.state() == SessionCaptureState.RELEASED) {
            if ("DECLINED".equals(outcome)) {
                return new SettlementResult(session, true);
            }
            throw new DecisionApiException(
                    HttpStatus.CONFLICT,
                    "SESSION_ALREADY_RELEASED",
                    "Pre-authorisation for this session was already released");
        }
        if (session.state() != SessionCaptureState.PRE_AUTHORIZED) {
            throw new DecisionApiException(
                    HttpStatus.CONFLICT,
                    "SESSION_NOT_PRE_AUTHORIZED",
                    "Session is not in PRE_AUTHORIZED state: " + session.state());
        }

        Instant now = clock.instant();
        switch (outcome) {
            case "TIMEOUT" -> throw new DecisionApiException(
                    HttpStatus.GATEWAY_TIMEOUT,
                    "CAPTURE_PROVIDER_TIMEOUT",
                    "Payment provider timed out; pre-authorisation kept intact for safe idempotent retry");
            case "DECLINED" -> {
                consentStore.releaseSpendCap(tenantId, session.driverRef(), session.preAuthorizedAmountMinor());
                String reason = defaultText(cmd.declineReason(), "PAYMENT_PROVIDER_DECLINED");
                SessionCaptureRecord released = session.withReleased(cdrId, reason, correlationId, now);
                sessionsById.put(session.sessionId(), released);
                sessionIdByCdrKey.put(cdrKey, session.sessionId());
                if (scopedIdemKey != null) {
                    sessionIdByCaptureIdempotencyKey.put(scopedIdemKey, session.sessionId());
                }
                consentStore.updateSessionState(session.sessionId(), tenantId, released.state().name(), 0L);
                recordOutboxEvent(released, EVENT_SESSION_RELEASED, cmd.traceparent(), now);
                return new SettlementResult(released, false);
            }
            case "CAPTURED", "APPROVED" -> {
                long captureAmount = cmd.capturedAmountMinor() > 0L
                        ? cmd.capturedAmountMinor()
                        : session.preAuthorizedAmountMinor();
                long releasedDelta = 0L;
                if (captureAmount < session.preAuthorizedAmountMinor()) {
                    releasedDelta = session.preAuthorizedAmountMinor() - captureAmount;
                    consentStore.releaseSpendCap(tenantId, session.driverRef(), releasedDelta);
                } else if (captureAmount > session.preAuthorizedAmountMinor()) {
                    long extraDebit = captureAmount - session.preAuthorizedAmountMinor();
                    boolean extraOk = consentStore.tryDebitSpendCap(tenantId, session.driverRef(), extraDebit);
                    if (!extraOk) {
                        throw new DecisionApiException(
                                HttpStatus.CONFLICT,
                                "SPEND_CAP_EXCEEDED",
                                "Capture amount exceeds driver daily spend cap");
                    }
                }
                String invoiceRef = deterministicInvoiceRef(tenantId, session.sessionId(), cdrId);
                SessionCaptureRecord captured = session.withCaptured(
                        captureAmount, releasedDelta, cdrId, invoiceRef, correlationId, now);
                sessionsById.put(session.sessionId(), captured);
                sessionIdByCdrKey.put(cdrKey, session.sessionId());
                if (scopedIdemKey != null) {
                    sessionIdByCaptureIdempotencyKey.put(scopedIdemKey, session.sessionId());
                }
                consentStore.updateSessionState(
                        session.sessionId(), tenantId, captured.state().name(), captureAmount);
                recordOutboxEvent(captured, EVENT_SESSION_CAPTURED, cmd.traceparent(), now);
                return new SettlementResult(captured, false);
            }
            default -> throw badReq(
                    "INVALID_PROVIDER_OUTCOME",
                    "providerOutcome must be one of CAPTURED, APPROVED, DECLINED, or TIMEOUT");
        }
    }

    public synchronized SettlementResult releasePreAuth(ReleaseCommand cmd) {
        Objects.requireNonNull(cmd, "cmd must not be null");
        String tenantId = normalizeTenant(cmd.tenantId());
        if (cmd.sessionId() == null) {
            throw badReq("INVALID_SESSION_ID", "sessionId is required");
        }
        SessionCaptureRecord session = requireOwnedSession(tenantId, cmd.sessionId());
        if (session.state() == SessionCaptureState.RELEASED) {
            return new SettlementResult(session, true);
        }
        if (session.state() == SessionCaptureState.CAPTURED) {
            throw new DecisionApiException(
                    HttpStatus.CONFLICT,
                    "SESSION_ALREADY_CAPTURED",
                    "Cannot release an already captured session");
        }
        if (session.state() != SessionCaptureState.PRE_AUTHORIZED) {
            throw new DecisionApiException(
                    HttpStatus.CONFLICT,
                    "SESSION_NOT_PRE_AUTHORIZED",
                    "Session is not in PRE_AUTHORIZED state: " + session.state());
        }
        Instant now = clock.instant();
        consentStore.releaseSpendCap(tenantId, session.driverRef(), session.preAuthorizedAmountMinor());
        String cdrId = normalizeOptionalKey(cmd.cdrId());
        String reason = defaultText(cmd.reason(), "PRE_AUTH_RELEASED");
        String correlationId = defaultText(cmd.correlationId(),
                "corr-rel-" + UUID.randomUUID().toString().substring(0, 8));
        SessionCaptureRecord released = session.withReleased(cdrId, reason, correlationId, now);
        sessionsById.put(session.sessionId(), released);
        if (cdrId != null) {
            sessionIdByCdrKey.put(tenantId + ":" + cdrId, session.sessionId());
        }
        consentStore.updateSessionState(session.sessionId(), tenantId, released.state().name(), 0L);
        recordOutboxEvent(released, EVENT_SESSION_RELEASED, cmd.traceparent(), now);
        return new SettlementResult(released, false);
    }

    public Optional<SessionCaptureRecord> findSession(String tenantId, UUID sessionId) {
        String normalizedTenant = normalizeTenant(tenantId);
        SessionCaptureRecord record = sessionsById.get(sessionId);
        if (record == null) {
            return Optional.empty();
        }
        if (!normalizedTenant.equals(record.tenantId())) {
            throw new DecisionApiException(
                    HttpStatus.FORBIDDEN,
                    "TENANT_MISMATCH",
                    "Session belongs to another tenant");
        }
        return Optional.of(record);
    }

    public void clearLocal() {
        sessionsById.clear();
        preAuthByIdempotencyKey.clear();
        sessionIdByCdrKey.clear();
        sessionIdByCaptureIdempotencyKey.clear();
    }

    private SessionCaptureRecord requireOwnedSession(String tenantId, UUID sessionId) {
        SessionCaptureRecord record = sessionsById.get(sessionId);
        if (record == null) {
            throw new DecisionApiException(
                    HttpStatus.NOT_FOUND, "SESSION_NOT_FOUND", "Session not found: " + sessionId);
        }
        if (!tenantId.equals(record.tenantId())) {
            throw new DecisionApiException(
                    HttpStatus.FORBIDDEN, "TENANT_MISMATCH", "Session belongs to another tenant");
        }
        return record;
    }

    private void recordOutboxEvent(
            SessionCaptureRecord record,
            String eventType,
            String traceparent,
            Instant now) {
        if (outboxRepository == null) {
            return;
        }
        try {
            UUID eventId = DeterministicEventId.fromCanonical(
                    TOPIC_SESSION_CAPTURE + "|" + record.tenantId() + "|"
                            + record.sessionId() + "|" + record.state().name());
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("eventId", eventId);
            payload.put("eventType", eventType);
            payload.put("occurredAt", now);
            payload.put("sessionId", record.sessionId());
            payload.put("tenantId", record.tenantId());
            payload.put("grantId", record.grantId());
            payload.put("decisionId", record.decisionId());
            payload.put("driverRef", record.driverRef());
            payload.put("hubId", record.hubId());
            payload.put("state", record.state().name());
            payload.put("preAuthorizedAmountMinor", record.preAuthorizedAmountMinor());
            payload.put("capturedAmountMinor", record.capturedAmountMinor());
            payload.put("releasedAmountMinor", record.releasedAmountMinor());
            payload.put("currency", record.currency());
            payload.put("cdrId", record.cdrId());
            payload.put("invoiceRef", record.invoiceRef());
            payload.put("invoiceCount", record.invoiceCount());
            payload.put("declineReason", record.declineReason());
            payload.put("correlationId", record.correlationId());

            Map<String, String> headers = new LinkedHashMap<>();
            headers.put("ce_specversion", "1.0");
            headers.put("ce_id", eventId.toString());
            headers.put("ce_type", eventType);
            headers.put("ce_source", "urn:evpnc:consent:decision");
            headers.put("ce_subject", record.sessionId().toString());
            headers.put("ce_time", now.toString());
            headers.put("X-Tenant-Id", record.tenantId());
            headers.put("X-Correlation-Id", record.correlationId());
            if (traceparent != null && !traceparent.isBlank()) {
                headers.put("traceparent", traceparent.trim());
            }

            outboxRepository.insertIdempotent(OutboxEvent.pending(
                    OutboxRepository.PRODUCER_DECISION,
                    record.tenantId(),
                    record.driverRef(),
                    "CHARGING_SESSION",
                    record.sessionId(),
                    eventId,
                    eventType,
                    TOPIC_SESSION_CAPTURE,
                    DeterministicEventId.decisionPartitionKey(record.tenantId(), record.driverRef()),
                    objectMapper.writeValueAsString(payload),
                    objectMapper.writeValueAsString(headers),
                    record.correlationId(),
                    traceparent,
                    0,
                    now));
        } catch (RuntimeException ex) {
            log.error("Failed persisting session capture outbox event for sessionId={}", record.sessionId(), ex);
        }
    }

    private static String deterministicInvoiceRef(String tenantId, UUID sessionId, String cdrId) {
        UUID derived = DeterministicEventId.fromCanonical(
                "invoice|" + tenantId + "|" + sessionId + "|" + cdrId);
        return "INV-" + derived.toString().replace("-", "").substring(0, 12).toUpperCase(Locale.ROOT);
    }

    private static String normalizeTenant(String tenantId) {
        if (tenantId == null || tenantId.isBlank()) {
            throw badReq("TENANT_HEADER_BLANK", "X-Tenant-Id header must not be blank");
        }
        return tenantId.trim().toLowerCase(Locale.ROOT);
    }

    private static String defaultText(String value, String fallback) {
        return (value == null || value.isBlank()) ? fallback : value.trim();
    }

    private static String normalizeOptionalKey(String raw) {
        return (raw == null || raw.isBlank()) ? null : raw.trim();
    }

    private static DecisionApiException badReq(String code, String message) {
        return new DecisionApiException(HttpStatus.BAD_REQUEST, code, message);
    }

    private record PreAuthEntry(UUID sessionId, String fingerprint, SessionCaptureRecord record) {
    }

    /**
     * Command for consented charging session pre-authorisation.
     */
    public record PreAuthCommand(
            String tenantId,
            String driverRef,
            String hubId,
            String emaid,
            String purposeCode,
            Set<String> requestedDataCategories,
            long amountMinor,
            String currency,
            String idempotencyKey,
            String correlationId,
            String traceparent) {
    }

    /**
     * Command for CDR capture settlement, decline compensation, or timeout handling.
     */
    public record CaptureCommand(
            String tenantId,
            UUID sessionId,
            String cdrId,
            long capturedAmountMinor,
            String providerOutcome,
            String declineReason,
            String idempotencyKey,
            String correlationId,
            String traceparent) {
    }

    /**
     * Command for explicit pre-authorisation release and spend-cap compensation.
     */
    public record ReleaseCommand(
            String tenantId,
            UUID sessionId,
            String cdrId,
            String reason,
            String correlationId,
            String traceparent) {
    }

    /**
     * Settlement outcome pairing the current {@link SessionCaptureRecord} with replay status.
     */
    public record SettlementResult(SessionCaptureRecord record, boolean idempotentReplay) {
    }
}
