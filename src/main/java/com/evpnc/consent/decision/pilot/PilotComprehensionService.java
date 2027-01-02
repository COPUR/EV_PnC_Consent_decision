package com.evpnc.consent.decision.pilot;

import com.evpnc.consent.decision.api.DecisionApiException;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Clock;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;

/**
 * Scores and persists CON-19 ([K-13]) pilot readiness driver consent comprehension test runs (T-RC-16).
 * Validates all inputs atomically before persisting append-only compliance evidence (fail-closed)
 * and enforces strict tenant isolation.
 */
public class PilotComprehensionService {

    public static final String EVIDENCE_CODE = "T-RC-16";
    public static final String WORKFLOW_ID =
            "/con/consent-grant-revoke/consent-pilot-readiness/mvp-1/"
                    + "driver-comprehension-test/v01/record-comprehension-results";
    public static final String METRIC_RUNS = "evpnc.pilot.comprehension.runs";

    private static final int MAX_TENANT_LENGTH = 64;
    private static final int MAX_COHORT_LENGTH = 128;
    private static final int MAX_NOTICE_VERSION_LENGTH = 64;
    private static final Pattern PSEUDONYMOUS_DRIVER_REF = Pattern.compile("^[A-Za-z0-9._:-]{1,128}$");
    private static final Pattern TCKN_NUMERIC_PATTERN = Pattern.compile("^\\d{11}$");
    private static final BigDecimal ONE_HUNDRED = BigDecimal.valueOf(100);

    private final PilotComprehensionConfig config;
    private final PilotComprehensionRepository repository;
    private final Clock clock;
    private final Counter passedCounter;
    private final Counter failedCounter;

    public PilotComprehensionService(
            PilotComprehensionConfig config,
            PilotComprehensionRepository repository,
            Clock clock,
            MeterRegistry meterRegistry) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.repository = Objects.requireNonNull(repository, "repository must not be null");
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
    }

    public ComprehensionTestResult recordResult(String tenantId, ComprehensionTestRequest request) {
        String normalizedTenant = normalizeTenant(tenantId);
        if (request == null) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_COMPREHENSION_REQUEST",
                    "Comprehension test payload is required");
        }
        String cohortId = requireBoundedString(
                request.cohortId(), MAX_COHORT_LENGTH, "cohortId");
        String noticeVersion = requireBoundedString(
                request.noticeVersion(), MAX_NOTICE_VERSION_LENGTH, "noticeVersion");

        List<DriverComprehensionSubmission> submissions = request.submissions();
        if (submissions == null || submissions.size() < config.minDrivers()) {
            int actual = submissions == null ? 0 : submissions.size();
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "INSUFFICIENT_DRIVER_SAMPLE",
                    "At least " + config.minDrivers() + " drivers are required for T-RC-16, got " + actual);
        }

        ScoreTally tally = validateAndScoreSubmissions(submissions);
        double accuracyPercent = roundDownTwoDecimals(tally.correctAnswers(), tally.totalQuestions());
        double dataSharedPercent = roundDownTwoDecimals(tally.dataSharedCorrect(), tally.dataSharedTotal());
        double recipientPercent = roundDownTwoDecimals(tally.recipientCorrect(), tally.recipientTotal());
        ComprehensionGateStatus gateStatus = isAccuracyAtLeastThreshold(
                tally.correctAnswers(), tally.totalQuestions(), config.minAccuracyPercent())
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
                tally.totalQuestions(),
                tally.correctAnswers(),
                accuracyPercent,
                dataSharedPercent,
                recipientPercent,
                config.minAccuracyPercent(),
                config.minDrivers(),
                gateStatus,
                now);

        ComprehensionTestResult persisted = repository.save(result);
        if (gateStatus == ComprehensionGateStatus.PASSED) {
            passedCounter.increment();
        } else {
            failedCounter.increment();
        }
        return persisted;
    }

    public ComprehensionTestResult findResult(String tenantId, UUID runId) {
        String normalizedTenant = normalizeTenant(tenantId);
        Objects.requireNonNull(runId, "runId must not be null");
        ComprehensionTestResult found = repository.findById(runId)
                .orElseThrow(() -> new DecisionApiException(
                        HttpStatus.NOT_FOUND,
                        "COMPREHENSION_RUN_NOT_FOUND",
                        "Comprehension test run not found: " + runId));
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
        return repository.findByTenant(normalizedTenant, config.maxStoredRuns());
    }

    static String normalizeTenant(String tenantId) {
        if (tenantId == null || tenantId.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "TENANT_HEADER_BLANK",
                    "X-Tenant-Id header must not be blank");
        }
        String normalized = tenantId.trim().toLowerCase(Locale.ROOT);
        if (normalized.length() > MAX_TENANT_LENGTH) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_COMPREHENSION_REQUEST",
                    "X-Tenant-Id exceeds maximum length of " + MAX_TENANT_LENGTH);
        }
        return normalized;
    }

    private static ScoreTally validateAndScoreSubmissions(List<DriverComprehensionSubmission> submissions) {
        Set<String> seenDrivers = new HashSet<>();
        int totalQuestions = 0;
        int correctAnswers = 0;
        int dataSharedTotal = 0;
        int dataSharedCorrect = 0;
        int recipientTotal = 0;
        int recipientCorrect = 0;

        for (DriverComprehensionSubmission submission : submissions) {
            if (submission == null) {
                throw new DecisionApiException(
                        HttpStatus.BAD_REQUEST,
                        "INVALID_DRIVER_SUBMISSION",
                        "Each submission must include a pseudonymous driverRef");
            }
            String driverKey = validatePseudonymousDriverRef(submission.driverRef());
            if (!seenDrivers.add(driverKey)) {
                throw new DecisionApiException(
                        HttpStatus.BAD_REQUEST,
                        "DUPLICATE_DRIVER_REF",
                        "Duplicate driverRef in comprehension cohort");
            }
            List<DriverComprehensionAnswer> answers = submission.answers();
            if (answers == null || answers.isEmpty()) {
                throw new DecisionApiException(
                        HttpStatus.BAD_REQUEST,
                        "INVALID_DRIVER_SUBMISSION",
                        "Each driver submission must contain at least one answer");
            }
            DriverTally driverTally = validateAndScoreDriverAnswers(answers);
            totalQuestions += driverTally.total();
            correctAnswers += driverTally.correct();
            dataSharedTotal += driverTally.dataSharedTotal();
            dataSharedCorrect += driverTally.dataSharedCorrect();
            recipientTotal += driverTally.recipientTotal();
            recipientCorrect += driverTally.recipientCorrect();
        }

        return new ScoreTally(
                totalQuestions,
                correctAnswers,
                dataSharedTotal,
                dataSharedCorrect,
                recipientTotal,
                recipientCorrect);
    }

    private static DriverTally validateAndScoreDriverAnswers(List<DriverComprehensionAnswer> answers) {
        Set<String> seenQuestions = new HashSet<>();
        int total = 0;
        int correct = 0;
        int dataSharedTotal = 0;
        int dataSharedCorrect = 0;
        int recipientTotal = 0;
        int recipientCorrect = 0;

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
                        "Duplicate questionId in driver submission: " + qKey);
            }
            total++;
            if (answer.correct()) {
                correct++;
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

        if (dataSharedTotal == 0 || recipientTotal == 0) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "MISSING_REQUIRED_CATEGORIES",
                    "T-RC-16 requires every driver to answer both DATA_SHARED (what is shared) "
                            + "and RECIPIENT_PARTY (with whom)");
        }
        return new DriverTally(
                total, correct, dataSharedTotal, dataSharedCorrect, recipientTotal, recipientCorrect);
    }

    private static String validatePseudonymousDriverRef(String rawDriverRef) {
        if (rawDriverRef == null || rawDriverRef.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_DRIVER_SUBMISSION",
                    "Each submission must include a pseudonymous driverRef");
        }
        String trimmed = rawDriverRef.trim();
        if (!PSEUDONYMOUS_DRIVER_REF.matcher(trimmed).matches()
                || TCKN_NUMERIC_PATTERN.matcher(trimmed).matches()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_DRIVER_SUBMISSION",
                    "driverRef must be a pseudonymous identifier without PII");
        }
        return trimmed.toLowerCase(Locale.ROOT);
    }

    private static String requireBoundedString(String value, int maxLength, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_COMPREHENSION_REQUEST",
                    fieldName + " is required");
        }
        String trimmed = value.trim();
        if (trimmed.length() > maxLength) {
            throw new DecisionApiException(
                    HttpStatus.BAD_REQUEST,
                    "INVALID_COMPREHENSION_REQUEST",
                    fieldName + " exceeds maximum length of " + maxLength);
        }
        return trimmed;
    }

    private static boolean isAccuracyAtLeastThreshold(
            int correctAnswers,
            int totalQuestions,
            double minAccuracyPercent) {
        BigDecimal lhs = BigDecimal.valueOf(correctAnswers).multiply(ONE_HUNDRED);
        BigDecimal rhs = BigDecimal.valueOf(minAccuracyPercent)
                .multiply(BigDecimal.valueOf(totalQuestions));
        return lhs.compareTo(rhs) >= 0;
    }

    private static double roundDownTwoDecimals(int numerator, int denominator) {
        return BigDecimal.valueOf(numerator)
                .multiply(ONE_HUNDRED)
                .divide(BigDecimal.valueOf(denominator), 2, RoundingMode.DOWN)
                .doubleValue();
    }

    private record ScoreTally(
            int totalQuestions,
            int correctAnswers,
            int dataSharedTotal,
            int dataSharedCorrect,
            int recipientTotal,
            int recipientCorrect) {
    }

    private record DriverTally(
            int total,
            int correct,
            int dataSharedTotal,
            int dataSharedCorrect,
            int recipientTotal,
            int recipientCorrect) {
    }
}
