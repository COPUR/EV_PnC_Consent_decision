package com.evpnc.consent.decision.api;

import com.evpnc.consent.decision.model.DecisionEvaluationRequest;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionResponse;
import com.evpnc.consent.decision.service.ConsentDecisionService;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * REST API for fail-closed Roaming PDP evaluation ({@code POST /v1/decisions/evaluate},
 * with backward-compatible {@code POST /v1/decisions:evaluate} alias).
 */
@RestController
@RequestMapping("/v1")
public class DecisionController {

    public static final String HEADER_TENANT_ID = "X-Tenant-Id";
    public static final String HEADER_CORRELATION_ID = "X-Correlation-Id";
    public static final String HEADER_TRACEPARENT = "traceparent";
    public static final String HEADER_MANDATE_ID = "X-Mandate-Id";

    private final ConsentDecisionService decisionService;

    public DecisionController(ConsentDecisionService decisionService) {
        this.decisionService = Objects.requireNonNull(decisionService, "decisionService must not be null");
    }

    @PostMapping({"/decisions/evaluate", "/decisions:evaluate"})
    public ResponseEntity<DecisionResponse> evaluate(
            @RequestHeader(HEADER_TENANT_ID) String tenantId,
            @RequestHeader(value = HEADER_CORRELATION_ID, required = false) String correlationHeader,
            @RequestHeader(value = HEADER_TRACEPARENT, required = false) String traceparent,
            @RequestHeader(value = HEADER_MANDATE_ID, required = false) String mandateId,
            @RequestBody DecisionEvaluationRequest request) {
        if (tenantId == null || tenantId.isBlank()) {
            throw new DecisionApiException(HttpStatus.BAD_REQUEST, "TENANT_HEADER_BLANK",
                    "X-Tenant-Id header must not be blank");
        }
        if (request == null) {
            throw new DecisionApiException(HttpStatus.BAD_REQUEST, "REQUEST_BODY_MISSING",
                    "Decision evaluation payload is required");
        }
        String correlationId = resolveCorrelationId(request.correlationId(), correlationHeader);
        DecisionResponse response = decisionService.evaluate(new ConsentDecisionService.EvaluateCommand(
                tenantId,
                request.driverRef(),
                request.hubId(),
                request.purposeCode(),
                request.requestedDataCategories(),
                correlationId,
                traceparent,
                mandateId));

        CacheControl cacheControl = response.outcome() == DecisionOutcome.ALLOW
                ? CacheControl.maxAge(response.ttlSeconds(), TimeUnit.SECONDS).cachePrivate()
                : CacheControl.noStore();

        return ResponseEntity.ok()
                .cacheControl(cacheControl)
                .header(HEADER_CORRELATION_ID, response.correlationId())
                .body(response);
    }

    private static String resolveCorrelationId(String bodyCorrelation, String headerCorrelation) {
        if (bodyCorrelation != null && !bodyCorrelation.isBlank()) {
            return bodyCorrelation.trim();
        }
        if (headerCorrelation != null && !headerCorrelation.isBlank()) {
            return headerCorrelation.trim();
        }
        return "corr-" + UUID.randomUUID();
    }
}
