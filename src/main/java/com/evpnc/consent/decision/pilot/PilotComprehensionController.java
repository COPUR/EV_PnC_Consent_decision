package com.evpnc.consent.decision.pilot;

import com.evpnc.consent.decision.api.DecisionApiException;
import com.evpnc.consent.decision.api.DecisionController;
import com.evpnc.consent.decision.shared.CommandIdempotencyCache;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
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
 * REST endpoints for CON-19 ([K-13]) pilot readiness driver consent comprehension verification (T-RC-16).
 */
@RestController
@RequestMapping("/v1/pilot/comprehension-tests")
public class PilotComprehensionController {

    private static final String HEADER_IDEMPOTENCY_KEY = "Idempotency-Key";
    private static final String OPERATION_RECORD = "record_comprehension_test";

    private final PilotComprehensionService comprehensionService;
    private final CommandIdempotencyCache idempotencyCache;

    public PilotComprehensionController(
            PilotComprehensionService comprehensionService,
            CommandIdempotencyCache idempotencyCache) {
        this.comprehensionService = Objects.requireNonNull(
                comprehensionService, "comprehensionService must not be null");
        this.idempotencyCache = Objects.requireNonNull(
                idempotencyCache, "idempotencyCache must not be null");
    }

    @PostMapping
    public ResponseEntity<Map<String, Object>> recordComprehensionTest(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @RequestHeader(value = HEADER_IDEMPOTENCY_KEY, required = false) String idempotencyKey,
            @RequestBody ComprehensionTestRequest request) {
        String normalizedTenant = PilotComprehensionService.normalizeTenant(tenantId);
        String fingerprint = buildFingerprint(normalizedTenant, request);

        Map<String, Object> body = idempotencyCache.execute(
                OPERATION_RECORD, normalizedTenant, idempotencyKey, fingerprint, () -> {
                    ComprehensionTestResult result = comprehensionService.recordResult(normalizedTenant, request);
                    return toResponseMap(result);
                });

        return ResponseEntity.created(URI.create("/v1/pilot/comprehension-tests/" + body.get("runId")))
                .body(body);
    }

    @GetMapping("/{runId}")
    public ResponseEntity<ComprehensionTestResult> getComprehensionTest(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId,
            @PathVariable String runId) {
        return ResponseEntity.ok(comprehensionService.findResult(tenantId, parseRunId(runId)));
    }

    @GetMapping
    public ResponseEntity<List<ComprehensionTestResult>> listComprehensionTests(
            @RequestHeader(DecisionController.HEADER_TENANT_ID) String tenantId) {
        return ResponseEntity.ok(comprehensionService.listResults(tenantId));
    }

    private static UUID parseRunId(String rawRunId) {
        try {
            return UUID.fromString(Objects.requireNonNullElse(rawRunId, "").trim());
        } catch (IllegalArgumentException ex) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_RUN_ID",
                    "runId must be a valid UUID");
        }
    }

    private static Map<String, Object> toResponseMap(ComprehensionTestResult result) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("runId", result.runId().toString());
        map.put("tenantId", result.tenantId());
        map.put("cohortId", result.cohortId());
        map.put("noticeVersion", result.noticeVersion());
        map.put("evidenceCode", result.evidenceCode());
        map.put("workflowId", result.workflowId());
        map.put("driverCount", result.driverCount());
        map.put("totalQuestions", result.totalQuestions());
        map.put("correctAnswers", result.correctAnswers());
        map.put("accuracyPercent", result.accuracyPercent());
        map.put("dataSharedAccuracyPercent", result.dataSharedAccuracyPercent());
        map.put("recipientPartyAccuracyPercent", result.recipientPartyAccuracyPercent());
        map.put("requiredThresholdPercent", result.requiredThresholdPercent());
        map.put("requiredMinDrivers", result.requiredMinDrivers());
        map.put("gateStatus", result.gateStatus().name());
        map.put("recordedAt", result.recordedAt().toString());
        return map;
    }

    private static String buildFingerprint(String normalizedTenant, ComprehensionTestRequest request) {
        if (request == null) {
            return normalizedTenant + "|null";
        }
        StringBuilder sb = new StringBuilder();
        appendPart(sb, normalizedTenant);
        appendPart(sb, request.cohortId());
        appendPart(sb, request.noticeVersion());
        if (request.submissions() != null) {
            sb.append(request.submissions().size()).append('|');
            for (DriverComprehensionSubmission sub : request.submissions()) {
                if (sub == null) {
                    sb.append("null|");
                    continue;
                }
                appendPart(sb, sub.driverRef());
                if (sub.answers() != null) {
                    sb.append(sub.answers().size()).append('|');
                    for (DriverComprehensionAnswer ans : sub.answers()) {
                        if (ans == null) {
                            sb.append("null|");
                        } else {
                            appendPart(sb, ans.questionId());
                            appendPart(sb, ans.category() == null ? null : ans.category().name());
                            sb.append(ans.correct()).append('|');
                        }
                    }
                } else {
                    sb.append("null|");
                }
            }
        } else {
            sb.append("null|");
        }
        return sb.toString();
    }

    private static void appendPart(StringBuilder sb, String value) {
        if (value == null) {
            sb.append("null|");
            return;
        }
        sb.append(value.length()).append(':').append(value).append('|');
    }
}
