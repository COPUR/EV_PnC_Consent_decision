package com.evpnc.consent.decision.pilot;

import com.evpnc.consent.decision.api.DecisionApiException;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;

/**
 * Scores and records CON-19 ([K-13]) pilot readiness driver consent comprehension test runs (T-RC-16).
 * Validates all inputs atomically before persisting any state (fail-closed) and enforces tenant isolation.
 */
public class PilotComprehensionService {

    public static final String EVIDENCE_CODE = "T-RC-16";
    public static final String WORKFLOW_ID =
            "/con/consent-grant-revoke/consent-pilot-readiness/mvp-1/"
                    + "driver-comprehension-test/v01/record-comprehension-results";
    public static final String METRIC_RUNS = "evpnc.pilot.comprehension.runs";

    private final PilotComprehensionConfig config;
    private final Clock clock;
    private final Counter passedCounter;
    private final Counter failedCounter;
    private final Map<UUID, ComprehensionTestResult> runs;

    public PilotComprehensionService(
            PilotComprehensionConfig config,
            Clock clock,
            MeterRegistry meterRegistry) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        MeterRegistry registry = meterRegistry != null ? meterRegistry : new SimpleMeterRegistry();
        this.passedCounter = Counter.builder(METRIC_RUNS)
                .tag("gate_status", ComprehensionGateStatus.PASSED.name())
                .description("Number of pilot driver comprehension test runs")
                .register(registry);
        this.failedCounter = Counter.builder(METRIC_RUNS)
                .tag("gate_status", ComprehensionGateStatus.FAILED.name())
                .description("Number of pilot driver comprehension test runs")
                .register(registry);
        int maxRuns = config.maxStoredRuns();
        this.runs = new LinkedHashMap<>(Math.min(64, maxRuns), 0.75f, false) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<UUID, ComprehensionTestResult> eldest) {
                return size() > maxRuns;
            }
        };
    }

    public ComprehensionTestResult recordResult(String tenantId, ComprehensionTestRequest request) {
        String normalizedTenant = normalizeTenant(tenantId);
        if (request == null) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_COMPREHENSION_REQUEST",
                    "Comprehension test payload is required");
        }
        String cohortId = requireNonBlank(
                request.cohortId(), "INVALID_COMPREHENSION_REQUEST", "cohortId is required");
        String noticeVersion = requireNonBlank(
                request.noticeVersion(), "INVALID_COMPREHENSION_REQUEST", "noticeVersion is required");

        List<DriverComprehensionSubmission> submissions = request.submissions();
        if (submissions == null || submissions.size() < config.minDrivers()) {
            int actual = submissions == null ? 0 : submissions.size();
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "INSUFFICIENT_DRIVER_SAMPLE",
                    "At least " + config.minDrivers() + " drivers are required for T-RC-16, got " + actual);
        }

        Set<String> seenDrivers = new HashSet<>();
        int totalQuestions = 0;
        int correctAnswers = 0;
        int dataSharedTotal = 0;
        int dataSharedCorrect = 0;
        int recipientTotal = 0;
        int recipientCorrect = 0;

        for (DriverComprehensionSubmission submission : submissions) {
            if (submission == null || submission.driverRef() == null || submission.driverRef().isBlank()) {
                throw new DecisionApiException(
                        HttpStatus.BAD_REQUEST,
                        "INVALID_DRIVER_SUBMISSION",
                        "Each submission must include a pseudonymous driverRef");
            }
            String driverKey = submission.driverRef().trim().toLowerCase(Locale.ROOT);
            if (!seenDrivers.add(driverKey)) {
                throw new DecisionApiException(
                        HttpStatus.BAD_REQUEST,
                        "DUPLICATE_DRIVER_REF",
                        "Duplicate driverRef in comprehension cohort: " + submission.driverRef().trim());
            }
            List<DriverComprehensionAnswer> answers = submission.answers();
            if (answers == null || answers.isEmpty()) {
                throw new DecisionApiException(
                        HttpStatus.BAD_REQUEST,
                        "INVALID_DRIVER_SUBMISSION",
                        "Each driver submission must contain at least one answer");
            }
            Set<String> seenQuestions = new HashSet<>();
            for (DriverComprehensionAnswer answer : answers) {
                if (answer == null || answer.questionId() == null || answer.questionId().isBlank()
                        || answer.category() == null) {
                    throw new DecisionApiException(
                            HttpStatus.BAD_REQUEST,
                            "INVALID_COMPREHENSION_ANSWER",
                            "Each answer must specify questionId and category");
                }
                String qKey = answer.questionId().trim().toLowerCase(Locale.ROOT);
                if (!seenQuestions.add(qKey)) {
                    throw new DecisionApiException(
                            HttpStatus.BAD_REQUEST,
                            "DUPLICATE_QUESTION_ID",
                            "Duplicate questionId for driver " + submission.driverRef().trim() + ": " + qKey);
                }
                totalQuestions++;
                if (answer.correct()) {
                    correctAnswers++;
                }
                if (answer.category() == ComprehensionQuestionCategory.DATA_SHARED) {
                    dataSharedTotal++;
                    if (answer.correct()) {
                        dataSharedCorrect++;
                    }
                } else if (answer.category() == ComprehensionQuestionCategory.RECIPIENT_PARTY) {
                    recipientTotal++;
                    if (answer.correct()) {
                        recipientCorrect++;
                    }
                }
            }
        }

        if (dataSharedTotal == 0 || recipientTotal == 0) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "MISSING_REQUIRED_CATEGORIES",
                    "T-RC-16 requires answers covering both DATA_SHARED (what is shared) "
                            + "and RECIPIENT_PARTY (with whom)");
        }

        double accuracyPercent = roundTwoDecimals((correctAnswers * 100.0) / totalQuestions);
        double dataSharedPercent = roundTwoDecimals((dataSharedCorrect * 100.0) / dataSharedTotal);
        double recipientPercent = roundTwoDecimals((recipientCorrect * 100.0) / recipientTotal);
        ComprehensionGateStatus gateStatus = accuracyPercent >= config.minAccuracyPercent()
                ? ComprehensionGateStatus.PASSED
                : ComprehensionGateStatus.FAILED;

        UUID runId = UUID.randomUUID();
        Instant now = clock.instant();
        ComprehensionTestResult result = new ComprehensionTestResult(
                runId,
                normalizedTenant,
                cohortId,
                noticeVersion,
                EVIDENCE_CODE,
                WORKFLOW_ID,
                submissions.size(),
                totalQuestions,
                correctAnswers,
                accuracyPercent,
                dataSharedPercent,
                recipientPercent,
                config.minAccuracyPercent(),
                config.minDrivers(),
                gateStatus,
                now);

        synchronized (runs) {
            runs.put(runId, result);
        }
        if (gateStatus == ComprehensionGateStatus.PASSED) {
            passedCounter.increment();
        } else {
            failedCounter.increment();
        }
        return result;
    }

    public ComprehensionTestResult findResult(String tenantId, UUID runId) {
        String normalizedTenant = normalizeTenant(tenantId);
        Objects.requireNonNull(runId, "runId must not be null");
        ComprehensionTestResult found;
        synchronized (runs) {
            found = runs.get(runId);
        }
        if (found == null) {
            throw new DecisionApiException(
                    HttpStatus.NOT_FOUND,
                    "COMPREHENSION_RUN_NOT_FOUND",
                    "Comprehension test run not found: " + runId);
        }
        if (!normalizedTenant.equals(found.tenantId())) {
            throw new DecisionApiException(
                    HttpStatus.FORBIDDEN,
                    "TENANT_MISMATCH",
                    "Comprehension test run belongs to another tenant");
        }
        return found;
    }

    public List<ComprehensionTestResult> listResults(String tenantId) {
        String normalizedTenant = normalizeTenant(tenantId);
        synchronized (runs) {
            return runs.values().stream()
                    .filter(r -> normalizedTenant.equals(r.tenantId()))
                    .toList();
        }
    }

    public void clear() {
        synchronized (runs) {
            runs.clear();
        }
    }

    static String normalizeTenant(String tenantId) {
        if (tenantId == null || tenantId.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "TENANT_HEADER_BLANK",
                    "X-Tenant-Id header must not be blank");
        }
        return tenantId.trim().toLowerCase(Locale.ROOT);
    }

    private static String requireNonBlank(String value, String code, String message) {
        if (value == null || value.isBlank()) {
            throw new DecisionApiException(HttpStatus.BAD_REQUEST, code, message);
        }
        return value.trim();
    }

    private static double roundTwoDecimals(double value) {
        return Math.round(value * 100.0) / 100.0;
    }
}
