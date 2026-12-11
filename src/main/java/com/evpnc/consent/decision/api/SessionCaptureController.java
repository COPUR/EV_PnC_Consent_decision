package com.evpnc.consent.decision.api;

import com.evpnc.consent.decision.session.SessionCaptureRecord;
import com.evpnc.consent.decision.session.SessionCaptureService;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * REST endpoints for consented charging session pre-authorisation, capture,
 * decline compensation (pre-auth release with no invoice), and duplicate-CDR
 * idempotency ({@code EV-J4-CAPTURE}).
 */
@RestController
@RequestMapping("/v1/sessions")
public class SessionCaptureController {

    public static final String HEADER_IDEMPOTENCY_KEY = "Idempotency-Key";

    private final SessionCaptureService sessionCaptureService;

    public SessionCaptureController(SessionCaptureService sessionCaptureService) {
        this.sessionCaptureService = Objects.requireNonNull(
                sessionCaptureService, "sessionCaptureService must not be null");
    }

    @PostMapping("/pre-authorize")
    public ResponseEntity<Map<String, Object>> preAuthorize(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestHeader(value = HEADER_IDEMPOTENCY_KEY, required = false) String idempotencyKey,
            @RequestHeader(value = DecisionController.HEADER_CORRELATION_ID, required = false) String correlationId,
            @RequestHeader(value = DecisionController.HEADER_TRACEPARENT, required = false) String traceparent,
            @RequestBody PreAuthRequest request) {
        if (request == null) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, "INVALID_SESSION_REQUEST", "Pre-authorisation payload is required");
        }
        SessionCaptureService.SettlementResult result = sessionCaptureService.preAuthorize(
                new SessionCaptureService.PreAuthCommand(
                        tenantId,
                        request.driverRef(),
                        request.hubId(),
                        request.emaid(),
                        request.purposeCode(),
                        request.requestedDataCategories(),
                        request.amountMinor(),
                        request.currency(),
                        idempotencyKey,
                        correlationId,
                        traceparent));
        Map<String, Object> body = toResponseBody(result.record(), result.idempotentReplay());
        if (result.idempotentReplay()) {
            return ResponseEntity.ok(body);
        }
        return ResponseEntity.created(URI.create("/v1/sessions/" + result.record().sessionId())).body(body);
    }

    @PostMapping("/{sessionId}/capture")
    public ResponseEntity<Map<String, Object>> capture(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestHeader(value = HEADER_IDEMPOTENCY_KEY, required = false) String idempotencyKey,
            @RequestHeader(value = DecisionController.HEADER_CORRELATION_ID, required = false) String correlationId,
            @RequestHeader(value = DecisionController.HEADER_TRACEPARENT, required = false) String traceparent,
            @PathVariable UUID sessionId,
            @RequestBody CaptureRequest request) {
        if (request == null) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST, "INVALID_CAPTURE_REQUEST", "Capture payload is required");
        }
        SessionCaptureService.SettlementResult result = sessionCaptureService.captureOrCompensate(
                new SessionCaptureService.CaptureCommand(
                        tenantId,
                        sessionId,
                        request.cdrId(),
                        request.capturedAmountMinor(),
                        request.providerOutcome(),
                        request.declineReason(),
                        idempotencyKey,
                        correlationId,
                        traceparent));
        return ResponseEntity.ok(toResponseBody(result.record(), result.idempotentReplay()));
    }

    @PostMapping("/{sessionId}/release")
    public ResponseEntity<Map<String, Object>> release(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestHeader(value = DecisionController.HEADER_CORRELATION_ID, required = false) String correlationId,
            @RequestHeader(value = DecisionController.HEADER_TRACEPARENT, required = false) String traceparent,
            @PathVariable UUID sessionId,
            @RequestBody(required = false) ReleaseRequest request) {
        String cdrId = request == null ? null : request.cdrId();
        String reason = request == null ? null : request.reason();
        SessionCaptureService.SettlementResult result = sessionCaptureService.releasePreAuth(
                new SessionCaptureService.ReleaseCommand(
                        tenantId,
                        sessionId,
                        cdrId,
                        reason,
                        correlationId,
                        traceparent));
        return ResponseEntity.ok(toResponseBody(result.record(), result.idempotentReplay()));
    }

    @GetMapping("/{sessionId}")
    public ResponseEntity<Map<String, Object>> getSession(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @PathVariable UUID sessionId) {
        SessionCaptureRecord record = sessionCaptureService.findSession(tenantId, sessionId)
                .orElseThrow(() -> new DecisionApiException(
                        HttpStatus.NOT_FOUND, "SESSION_NOT_FOUND", "Session not found: " + sessionId));
        return ResponseEntity.ok(toResponseBody(record, false));
    }

    private static Map<String, Object> toResponseBody(SessionCaptureRecord r, boolean idempotentReplay) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("sessionId", r.sessionId());
        body.put("tenantId", r.tenantId());
        body.put("grantId", r.grantId());
        body.put("decisionId", r.decisionId());
        body.put("decisionOutcome", r.decisionOutcome());
        body.put("reasonCode", r.reasonCode());
        body.put("driverRef", r.driverRef());
        body.put("hubId", r.hubId());
        body.put("emaid", r.emaid());
        body.put("currency", r.currency());
        body.put("preAuthorizedAmountMinor", r.preAuthorizedAmountMinor());
        body.put("capturedAmountMinor", r.capturedAmountMinor());
        body.put("releasedAmountMinor", r.releasedAmountMinor());
        body.put("sessionState", r.state().name());
        body.put("cdrId", r.cdrId());
        body.put("invoiceRef", r.invoiceRef());
        body.put("invoiceCount", r.invoiceCount());
        body.put("receiptJws", r.receiptJws());
        body.put("declineReason", r.declineReason());
        body.put("correlationId", r.correlationId());
        body.put("idempotentReplay", idempotentReplay);
        body.put("createdAt", r.createdAt());
        body.put("updatedAt", r.updatedAt());
        return body;
    }

    /**
     * Request payload for {@code POST /v1/sessions/pre-authorize}.
     */
    public record PreAuthRequest(
            String driverRef,
            String hubId,
            String emaid,
            String purposeCode,
            Set<String> requestedDataCategories,
            long amountMinor,
            String currency) {
    }

    /**
     * Request payload for {@code POST /v1/sessions/{sessionId}/capture}.
     */
    public record CaptureRequest(
            String cdrId,
            long capturedAmountMinor,
            String providerOutcome,
            String declineReason) {
    }

    /**
     * Request payload for {@code POST /v1/sessions/{sessionId}/release}.
     */
    public record ReleaseRequest(String cdrId, String reason) {
    }
}
