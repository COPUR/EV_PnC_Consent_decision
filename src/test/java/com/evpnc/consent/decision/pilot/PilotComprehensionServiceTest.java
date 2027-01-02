package com.evpnc.consent.decision.pilot;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.evpnc.consent.decision.api.DecisionApiException;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

/**
 * Unit tests for CON-19 ([K-13] Pilot readiness: comprehension test with 20 drivers, T-RC-16).
 */
class PilotComprehensionServiceTest {

    private static final Instant FIXED_NOW = Instant.parse("2026-12-30T18:00:00Z");
    private static final String TENANT = "tr-evpnc-emsp-01";

    private SimpleMeterRegistry meterRegistry;
    private InMemoryPilotComprehensionRepository repository;
    private PilotComprehensionService service;

    @BeforeEach
    void setUp() {
        meterRegistry = new SimpleMeterRegistry();
        PilotComprehensionConfig config = new PilotComprehensionConfig(20, 80.0, 100);
        repository = new InMemoryPilotComprehensionRepository(100);
        service = new PilotComprehensionService(
                config,
                repository,
                Clock.fixed(FIXED_NOW, ZoneOffset.UTC),
                meterRegistry);
    }

    @Test
    void recordsPassingGateWhen20DriversAchieveAtLeast80PercentAccuracy() {
        // 20 drivers * 5 questions = 100 answers; 85 correct => 85.0% >= 80.0%
        ComprehensionTestRequest request = buildCohort("cohort-pilot-01", "v1.0", 20, 85);

        ComprehensionTestResult result = service.recordResult(TENANT, request);

        assertThat(result.runId()).isNotNull();
        assertThat(result.tenantId()).isEqualTo(TENANT);
        assertThat(result.cohortId()).isEqualTo("cohort-pilot-01");
        assertThat(result.noticeVersion()).isEqualTo("v1.0");
        assertThat(result.evidenceCode()).isEqualTo("T-RC-16");
        assertThat(result.workflowId()).isEqualTo(PilotComprehensionService.WORKFLOW_ID);
        assertThat(result.driverCount()).isEqualTo(20);
        assertThat(result.totalQuestions()).isEqualTo(100);
        assertThat(result.correctAnswers()).isEqualTo(85);
        assertThat(result.accuracyPercent()).isEqualTo(85.0);
        assertThat(result.requiredThresholdPercent()).isEqualTo(80.0);
        assertThat(result.requiredMinDrivers()).isEqualTo(20);
        assertThat(result.gateStatus()).isEqualTo(ComprehensionGateStatus.PASSED);
        assertThat(result.recordedAt()).isEqualTo(FIXED_NOW);
        assertThat(service.listResults(TENANT)).hasSize(1);
        assertThat(meterRegistry.counter(
                PilotComprehensionService.METRIC_RUNS, "gate_status", "PASSED").count()).isEqualTo(1.0);
    }

    @Test
    void recordsPassingGateAtExact80PercentBoundary() {
        ComprehensionTestRequest request = buildCohort("cohort-boundary", "v1.0", 20, 80);

        ComprehensionTestResult result = service.recordResult(TENANT, request);

        assertThat(result.accuracyPercent()).isEqualTo(80.0);
        assertThat(result.gateStatus()).isEqualTo(ComprehensionGateStatus.PASSED);
    }

    @Test
    void recordsFailedGateWhenAccuracyBelow80Percent() {
        // 79 / 100 = 79.0% < 80.0%
        ComprehensionTestRequest request = buildCohort("cohort-below", "v1.0", 20, 79);

        ComprehensionTestResult result = service.recordResult(TENANT, request);

        assertThat(result.accuracyPercent()).isEqualTo(79.0);
        assertThat(result.gateStatus()).isEqualTo(ComprehensionGateStatus.FAILED);
        assertThat(meterRegistry.counter(
                PilotComprehensionService.METRIC_RUNS, "gate_status", "FAILED").count()).isEqualTo(1.0);
    }

    @Test
    void rejectsFewerThan20DriversWithNoPartialState() {
        ComprehensionTestRequest request = buildCohort("cohort-too-small", "v1.0", 19, 95);

        assertThatThrownBy(() -> service.recordResult(TENANT, request))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException apiEx = (DecisionApiException) ex;
                    assertThat(apiEx.status()).isEqualTo(HttpStatus.BAD_REQUEST);
                    assertThat(apiEx.code()).isEqualTo("INSUFFICIENT_DRIVER_SAMPLE");
                });

        assertThat(service.listResults(TENANT)).isEmpty();
    }

    @Test
    void rejectsDuplicateDriverRefWithNoPartialState() {
        List<DriverComprehensionSubmission> submissions = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            String driverRef = (i == 19) ? "drv_pilot_000" : String.format("drv_pilot_%03d", i);
            submissions.add(new DriverComprehensionSubmission(driverRef, List.of(
                    new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.DATA_SHARED, true),
                    new DriverComprehensionAnswer("q2", ComprehensionQuestionCategory.RECIPIENT_PARTY, true))));
        }
        ComprehensionTestRequest request = new ComprehensionTestRequest("cohort-dup", "v1.0", submissions);

        assertThatThrownBy(() -> service.recordResult(TENANT, request))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException apiEx = (DecisionApiException) ex;
                    assertThat(apiEx.status()).isEqualTo(HttpStatus.BAD_REQUEST);
                    assertThat(apiEx.code()).isEqualTo("DUPLICATE_DRIVER_REF");
                });

        assertThat(service.listResults(TENANT)).isEmpty();
    }

    @Test
    void rejectsMissingRequiredWhatIsSharedOrWithWhomCategory() {
        List<DriverComprehensionSubmission> submissions = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            submissions.add(new DriverComprehensionSubmission(
                    String.format("drv_pilot_%03d", i),
                    List.of(new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.DATA_SHARED, true))));
        }
        ComprehensionTestRequest request = new ComprehensionTestRequest("cohort-no-recipient", "v1.0", submissions);

        assertThatThrownBy(() -> service.recordResult(TENANT, request))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException apiEx = (DecisionApiException) ex;
                    assertThat(apiEx.status()).isEqualTo(HttpStatus.BAD_REQUEST);
                    assertThat(apiEx.code()).isEqualTo("MISSING_REQUIRED_CATEGORIES");
                });

        assertThat(service.listResults(TENANT)).isEmpty();
    }

    @Test
    void enforcesTenantIsolationOnLookup() {
        ComprehensionTestResult saved = service.recordResult(
                TENANT, buildCohort("cohort-iso", "v1.0", 20, 90));

        assertThat(service.findResult(TENANT, saved.runId())).isEqualTo(saved);
        assertThatThrownBy(() -> service.findResult("other-tenant", saved.runId()))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException apiEx = (DecisionApiException) ex;
                    assertThat(apiEx.status()).isEqualTo(HttpStatus.FORBIDDEN);
                    assertThat(apiEx.code()).isEqualTo("TENANT_MISMATCH");
                });
    }

    @Test
    void validatesConfigBoundsAndAdditionalInvalidInputs() {
        assertThatThrownBy(() -> new PilotComprehensionConfig(0, 80.0, 10))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new PilotComprehensionConfig(20, 0.0, 10))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new PilotComprehensionConfig(20, 101.0, 10))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new PilotComprehensionConfig(20, 80.0, 0))
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> service.recordResult(" ", buildCohort("c", "v1", 20, 80)))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> service.recordResult(TENANT, null))
                .isInstanceOf(DecisionApiException.class);
        assertThatThrownBy(() -> service.recordResult(TENANT, new ComprehensionTestRequest(" ", "v1", List.of())))
                .isInstanceOf(DecisionApiException.class);

        List<DriverComprehensionSubmission> dupQuestion = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            dupQuestion.add(new DriverComprehensionSubmission(
                    String.format("drv_%03d", i),
                    List.of(
                            new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.DATA_SHARED, true),
                            new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.RECIPIENT_PARTY, true))));
        }
        assertThatThrownBy(() -> service.recordResult(
                TENANT, new ComprehensionTestRequest("cohort-dup-q", "v1", dupQuestion)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code()).isEqualTo("DUPLICATE_QUESTION_ID"));

        assertThatThrownBy(() -> service.findResult(TENANT, java.util.UUID.randomUUID()))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException apiEx = (DecisionApiException) ex;
                    assertThat(apiEx.status()).isEqualTo(HttpStatus.NOT_FOUND);
                    assertThat(apiEx.code()).isEqualTo("COMPREHENSION_RUN_NOT_FOUND");
                });
    }

    @Test
    void evictsOldestRunWhenBoundedCapacityExceeded() {
        PilotComprehensionService tiny = new PilotComprehensionService(
                new PilotComprehensionConfig(20, 80.0, 2),
                new InMemoryPilotComprehensionRepository(2),
                Clock.fixed(FIXED_NOW, ZoneOffset.UTC),
                new SimpleMeterRegistry());
        tiny.recordResult(TENANT, buildCohort("c1", "v1", 20, 80));
        tiny.recordResult(TENANT, buildCohort("c2", "v1", 20, 85));
        tiny.recordResult(TENANT, buildCohort("c3", "v1", 20, 90));

        assertThat(tiny.listResults(TENANT))
                .extracting(ComprehensionTestResult::cohortId)
                .containsExactly("c2", "c3");
    }

    @Test
    void rc16DoesNotRoundSubThresholdAccuracyUpToPass() {
        // 4004 total answers: 3203 correct => 79.995005% (< 80.0%), must FAIL closed rather than round up to 80.0%
        List<DriverComprehensionSubmission> submissions = new ArrayList<>(20);
        int remainingCorrect = 3203;
        for (int d = 0; d < 20; d++) {
            int questionCount = (d == 19) ? 204 : 200;
            List<DriverComprehensionAnswer> answers = new ArrayList<>(questionCount);
            for (int q = 0; q < questionCount; q++) {
                ComprehensionQuestionCategory cat = (q % 2 == 0)
                        ? ComprehensionQuestionCategory.DATA_SHARED
                        : ComprehensionQuestionCategory.RECIPIENT_PARTY;
                boolean correct = remainingCorrect > 0;
                if (correct) {
                    remainingCorrect--;
                }
                answers.add(new DriverComprehensionAnswer("q" + q, cat, correct));
            }
            submissions.add(new DriverComprehensionSubmission(
                    String.format("drv_precision_%03d", d), answers));
        }

        ComprehensionTestResult result = service.recordResult(
                TENANT, new ComprehensionTestRequest("cohort-sub-threshold", "v1.0", submissions));

        assertThat(result.gateStatus()).isEqualTo(ComprehensionGateStatus.FAILED);
        assertThat(result.accuracyPercent()).isLessThan(80.0);
    }

    @Test
    void rc16RejectsPiiLikeDriverRefAndMissingPerDriverRequiredCategory() {
        List<DriverComprehensionSubmission> emailCohort = new ArrayList<>(20);
        for (int i = 0; i < 20; i++) {
            String driverRef = (i == 0) ? "driver@example.com" : String.format("drv_pii_%03d", i);
            emailCohort.add(new DriverComprehensionSubmission(driverRef, List.of(
                    new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.DATA_SHARED, true),
                    new DriverComprehensionAnswer("q2", ComprehensionQuestionCategory.RECIPIENT_PARTY, true))));
        }
        assertThatThrownBy(() -> service.recordResult(
                TENANT, new ComprehensionTestRequest("cohort-email-pii", "v1.0", emailCohort)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException apiEx = (DecisionApiException) ex;
                    assertThat(apiEx.status()).isEqualTo(HttpStatus.BAD_REQUEST);
                    assertThat(apiEx.code()).isEqualTo("INVALID_DRIVER_SUBMISSION");
                    assertThat(apiEx.getMessage()).doesNotContain("driver@example.com");
                });

        String elevenDigitNationalId = "9".repeat(11);
        List<DriverComprehensionSubmission> numericIdCohort = new ArrayList<>(20);
        for (int i = 0; i < 20; i++) {
            String driverRef = (i == 0) ? elevenDigitNationalId : String.format("drv_num_%03d", i);
            numericIdCohort.add(new DriverComprehensionSubmission(driverRef, List.of(
                    new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.DATA_SHARED, true),
                    new DriverComprehensionAnswer("q2", ComprehensionQuestionCategory.RECIPIENT_PARTY, true))));
        }
        assertThatThrownBy(() -> service.recordResult(
                TENANT, new ComprehensionTestRequest("cohort-numeric-pii", "v1.0", numericIdCohort)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException apiEx = (DecisionApiException) ex;
                    assertThat(apiEx.status()).isEqualTo(HttpStatus.BAD_REQUEST);
                    assertThat(apiEx.code()).isEqualTo("INVALID_DRIVER_SUBMISSION");
                    assertThat(apiEx.getMessage()).doesNotContain(elevenDigitNationalId);
                });

        List<DriverComprehensionSubmission> partialCategoryCohort = new ArrayList<>(20);
        for (int i = 0; i < 20; i++) {
            List<DriverComprehensionAnswer> answers = (i == 19)
                    ? List.of(new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.DATA_SHARED, true))
                    : List.of(
                            new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.DATA_SHARED, true),
                            new DriverComprehensionAnswer("q2", ComprehensionQuestionCategory.RECIPIENT_PARTY, true));
            partialCategoryCohort.add(new DriverComprehensionSubmission(
                    String.format("drv_cat_%03d", i), answers));
        }
        assertThatThrownBy(() -> service.recordResult(
                TENANT, new ComprehensionTestRequest("cohort-partial-cat", "v1.0", partialCategoryCohort)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> {
                    DecisionApiException apiEx = (DecisionApiException) ex;
                    assertThat(apiEx.status()).isEqualTo(HttpStatus.BAD_REQUEST);
                    assertThat(apiEx.code()).isEqualTo("MISSING_REQUIRED_CATEGORIES");
                });

        assertThat(service.listResults(TENANT)).isEmpty();
    }

    @Test
    void rc16PersistedRunsSurviveServiceRestartAcrossSharedRepository() {
        ComprehensionTestResult recorded = service.recordResult(
                TENANT, buildCohort("cohort-durable", "v2.0", 20, 90));

        PilotComprehensionService restarted = new PilotComprehensionService(
                new PilotComprehensionConfig(20, 80.0, 100),
                repository,
                Clock.fixed(FIXED_NOW, ZoneOffset.UTC),
                new SimpleMeterRegistry());

        assertThat(restarted.findResult(TENANT, recorded.runId())).isEqualTo(recorded);
        assertThat(restarted.listResults(TENANT)).containsExactly(recorded);
    }

    @Test
    void rc16RejectsOverlongTenantCohortAndNoticeFieldsAndMalformedAnswers() {
        String long65 = "a".repeat(65);
        String long129 = "c".repeat(129);
        assertThatThrownBy(() -> service.recordResult(long65, buildCohort("c1", "v1", 20, 80)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("INVALID_COMPREHENSION_REQUEST"));
        assertThatThrownBy(() -> service.recordResult(TENANT, buildCohort(long129, "v1", 20, 80)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("INVALID_COMPREHENSION_REQUEST"));
        assertThatThrownBy(() -> service.recordResult(TENANT, buildCohort("c1", long65, 20, 80)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("INVALID_COMPREHENSION_REQUEST"));

        List<DriverComprehensionSubmission> nullSub = new ArrayList<>();
        nullSub.add(null);
        for (int i = 1; i < 20; i++) {
            nullSub.add(new DriverComprehensionSubmission(
                    String.format("drv_%03d", i),
                    List.of(
                            new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.DATA_SHARED, true),
                            new DriverComprehensionAnswer("q2", ComprehensionQuestionCategory.RECIPIENT_PARTY, true))));
        }
        assertThatThrownBy(() -> service.recordResult(
                TENANT, new ComprehensionTestRequest("c-null-sub", "v1", nullSub)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("INVALID_DRIVER_SUBMISSION"));

        List<DriverComprehensionSubmission> blankDriverRef = new ArrayList<>();
        blankDriverRef.add(new DriverComprehensionSubmission(
                "   ",
                List.of(
                        new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.DATA_SHARED, true),
                        new DriverComprehensionAnswer("q2", ComprehensionQuestionCategory.RECIPIENT_PARTY, true))));
        for (int i = 1; i < 20; i++) {
            blankDriverRef.add(new DriverComprehensionSubmission(
                    String.format("drv_%03d", i),
                    List.of(
                            new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.DATA_SHARED, true),
                            new DriverComprehensionAnswer("q2", ComprehensionQuestionCategory.RECIPIENT_PARTY, true))));
        }
        assertThatThrownBy(() -> service.recordResult(
                TENANT, new ComprehensionTestRequest("c-blank-driver", "v1", blankDriverRef)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("INVALID_DRIVER_SUBMISSION"));

        List<DriverComprehensionSubmission> emptyAns = new ArrayList<>();
        emptyAns.add(new DriverComprehensionSubmission("drv_000", List.of()));
        for (int i = 1; i < 20; i++) {
            emptyAns.add(new DriverComprehensionSubmission(
                    String.format("drv_%03d", i),
                    List.of(
                            new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.DATA_SHARED, true),
                            new DriverComprehensionAnswer("q2", ComprehensionQuestionCategory.RECIPIENT_PARTY, true))));
        }
        assertThatThrownBy(() -> service.recordResult(
                TENANT, new ComprehensionTestRequest("c-empty-ans", "v1", emptyAns)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("INVALID_DRIVER_SUBMISSION"));

        List<DriverComprehensionSubmission> blankQuestion = new ArrayList<>();
        blankQuestion.add(new DriverComprehensionSubmission(
                "drv_000",
                List.of(new DriverComprehensionAnswer(" ", ComprehensionQuestionCategory.DATA_SHARED, true))));
        for (int i = 1; i < 20; i++) {
            blankQuestion.add(new DriverComprehensionSubmission(
                    String.format("drv_%03d", i),
                    List.of(
                            new DriverComprehensionAnswer("q1", ComprehensionQuestionCategory.DATA_SHARED, true),
                            new DriverComprehensionAnswer("q2", ComprehensionQuestionCategory.RECIPIENT_PARTY, true))));
        }
        assertThatThrownBy(() -> service.recordResult(
                TENANT, new ComprehensionTestRequest("c-blank-q", "v1", blankQuestion)))
                .isInstanceOf(DecisionApiException.class)
                .satisfies(ex -> assertThat(((DecisionApiException) ex).code())
                        .isEqualTo("INVALID_COMPREHENSION_ANSWER"));
    }

    static ComprehensionTestRequest buildCohort(
            String cohortId,
            String noticeVersion,
            int driverCount,
            int totalCorrectOutOfFivePerDriver) {
        List<DriverComprehensionSubmission> submissions = new ArrayList<>(driverCount);
        int remainingCorrect = totalCorrectOutOfFivePerDriver;
        ComprehensionQuestionCategory[] categories = {
            ComprehensionQuestionCategory.DATA_SHARED,
            ComprehensionQuestionCategory.DATA_SHARED,
            ComprehensionQuestionCategory.RECIPIENT_PARTY,
            ComprehensionQuestionCategory.RECIPIENT_PARTY,
            ComprehensionQuestionCategory.REVOCATION_RIGHTS
        };
        for (int d = 0; d < driverCount; d++) {
            List<DriverComprehensionAnswer> answers = new ArrayList<>(categories.length);
            for (int q = 0; q < categories.length; q++) {
                boolean correct = remainingCorrect > 0;
                if (correct) {
                    remainingCorrect--;
                }
                answers.add(new DriverComprehensionAnswer("q" + (q + 1), categories[q], correct));
            }
            submissions.add(new DriverComprehensionSubmission(
                    String.format("drv_pilot_%03d", d), answers));
        }
        return new ComprehensionTestRequest(cohortId, noticeVersion, submissions);
    }
}
