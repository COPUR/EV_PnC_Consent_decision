package com.evpnc.consent.decision.perf;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.config.DecisionSloConfig;
import com.evpnc.consent.decision.model.DecisionOutcome;
import com.evpnc.consent.decision.model.DecisionReasonCode;
import com.evpnc.consent.decision.model.DecisionResponse;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import com.evpnc.consent.decision.service.ConsentDecisionService;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

/**
 * Scale Layer 1 and fail-closed integration test for CON-13 ({@code T-RC-06}, {@code RC-GATE-002..003},
 * {@code RC-SFG-001}, {@code RC-NFR-001}): verifies config-driven {@code p95 <= 50 ms} and
 * {@code >= 1,000 rps} budgets, bounded warm-cache read-model lookups, Micrometer telemetry,
 * and immediate event-fed cache invalidation.
 */
@SpringBootTest
@AutoConfigureMockMvc
class PdpScaleSloIntegrationTest {

    private static final String TENANT = "tr-evpnc-emsp-01";
    private static final String HUB = "hubject";
    private static final String PURPOSE = "ROAMING_TOKEN_SYNC";
    private static final int DRIVER_COUNT = 10;
    private static final int CONCURRENT_WORKERS = 8;
    private static final int EVALS_PER_WORKER = 500;
    private static final int HTTP_MEASURED_EVALS = 500;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private ConsentDecisionService decisionService;

    @Autowired
    private ConsentReadModelStore readModelStore;

    @Autowired
    private AsyncDecisionAuditSink auditSink;

    @Autowired
    private LocalOidcIssuerService localIssuerService;

    @Autowired
    private DecisionSloConfig sloConfig;

    @Autowired
    private MeterRegistry meterRegistry;

    private String bearerToken;

    @BeforeEach
    void setUp() {
        readModelStore.clear();
        auditSink.clear();
        bearerToken = localIssuerService.authenticateAndIssue(
                        "operator", "local-dev-operator-pass", TENANT, "http://localhost")
                .orElseThrow()
                .accessToken();
    }

    @Test
    void scaleLayer1MeetsConfigDrivenP95AndThroughputWithBoundedReadModelLookups() throws Exception {
        assertThat(sloConfig.cacheEnabled()).isTrue();
        assertThat(sloConfig.p95BudgetMs()).isEqualTo(50.0d);
        assertThat(sloConfig.minThroughputRps()).isEqualTo(1000);
        assertThat(decisionService.isCacheEnabled()).isTrue();

        Instant now = Instant.now();
        UUID safeguardId = UUID.randomUUID();
        readModelStore.upsertSafeguard(new SafeguardProjection(
                safeguardId, TENANT, 1L, HUB, "DE", "KVKK_STANDARD_CONTRACT",
                SafeguardStatus.ACTIVE, "KVKK-SCC-2026-SCALE",
                now.minusSeconds(60), now.plusSeconds(3600), now));

        for (int i = 0; i < DRIVER_COUNT; i++) {
            readModelStore.upsertGrant(new GrantProjection(
                    UUID.randomUUID(), TENANT, 1L, "drv_scale_" + i, HUB,
                    Set.of(PURPOSE), Set.of("TOKEN_UID", "EMAID_CONTRACT_REF"),
                    GrantStatus.ACTIVE, safeguardId,
                    now.minusSeconds(60), now.plusSeconds(3600), null, now));
        }

        // Warm cache via HTTP endpoint for every driver (1 miss + 1 read-model lookup per driver).
        for (int i = 0; i < DRIVER_COUNT; i++) {
            mockMvc.perform(post("/v1/decisions/evaluate")
                            .header("Authorization", "Bearer " + bearerToken)
                            .header("X-Tenant-Id", TENANT)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(evalPayload("drv_scale_" + i, "TOKEN_UID", "corr-warm-" + i)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.outcome").value("ALLOW"))
                    .andExpect(jsonPath("$.cacheHit").value(false));
        }

        double readLookupsBefore = counterValue(ConsentDecisionService.METRIC_READ_MODEL_LOOKUPS);
        double cacheHitsBefore = counterValue(ConsentDecisionService.METRIC_CACHE_HIT);
        double cacheMissesBefore = counterValue(ConsentDecisionService.METRIC_CACHE_MISS);
        long allowHitCountBefore = timerCount(ConsentDecisionService.METRIC_EVALUATE_LATENCY, "ALLOW", "hit");

        // Concurrent virtual-thread burst: 4,000 evaluations across 8 workers.
        int totalConcurrent = CONCURRENT_WORKERS * EVALS_PER_WORKER;
        long burstStartNanos = System.nanoTime();
        long[] serviceLatencies = new long[totalConcurrent];
        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Callable<long[]>> tasks = new ArrayList<>(CONCURRENT_WORKERS);
            for (int w = 0; w < CONCURRENT_WORKERS; w++) {
                final int workerId = w;
                tasks.add(() -> {
                    long[] localLatencies = new long[EVALS_PER_WORKER];
                    for (int j = 0; j < EVALS_PER_WORKER; j++) {
                        String driver = "drv_scale_" + ((workerId + j) % DRIVER_COUNT);
                        long callStart = System.nanoTime();
                        DecisionResponse resp = decisionService.evaluate(
                                new ConsentDecisionService.EvaluateCommand(
                                        TENANT, driver, HUB, PURPOSE, Set.of("TOKEN_UID"),
                                        "corr-burst-" + workerId + "-" + j, null));
                        localLatencies[j] = System.nanoTime() - callStart;
                        assertThat(resp.outcome()).isEqualTo(DecisionOutcome.ALLOW);
                        assertThat(resp.cacheHit()).isTrue();
                    }
                    return localLatencies;
                });
            }
            List<Future<long[]>> futures = executor.invokeAll(tasks);
            int offset = 0;
            for (Future<long[]> future : futures) {
                long[] part = future.get();
                System.arraycopy(part, 0, serviceLatencies, offset, part.length);
                offset += part.length;
            }
        }
        long burstElapsedNanos = Math.max(1L, System.nanoTime() - burstStartNanos);
        double throughputRps = totalConcurrent / (burstElapsedNanos / 1_000_000_000.0d);
        double serviceP95Ms = percentile95Ms(serviceLatencies);

        assertThat(throughputRps).isGreaterThanOrEqualTo(sloConfig.minThroughputRps());
        assertThat(serviceP95Ms).isLessThanOrEqualTo(sloConfig.p95BudgetMs());

        // HTTP-layer cached evaluations through Bearer JWT filter and DecisionController.
        long[] httpLatencies = new long[HTTP_MEASURED_EVALS];
        String cachedBody = evalPayload("drv_scale_0", "TOKEN_UID", "corr-http-slo");
        for (int i = 0; i < HTTP_MEASURED_EVALS; i++) {
            long reqStart = System.nanoTime();
            mockMvc.perform(post("/v1/decisions/evaluate")
                            .header("Authorization", "Bearer " + bearerToken)
                            .header("X-Tenant-Id", TENANT)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(cachedBody))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.cacheHit").value(true));
            httpLatencies[i] = System.nanoTime() - reqStart;
        }
        double httpP95Ms = percentile95Ms(httpLatencies);
        assertThat(httpP95Ms).isLessThanOrEqualTo(sloConfig.p95BudgetMs());

        int totalWarmCalls = totalConcurrent + HTTP_MEASURED_EVALS;
        assertThat(counterValue(ConsentDecisionService.METRIC_READ_MODEL_LOOKUPS) - readLookupsBefore)
                .isZero();
        assertThat(counterValue(ConsentDecisionService.METRIC_CACHE_HIT) - cacheHitsBefore)
                .isEqualTo(totalWarmCalls);
        assertThat(counterValue(ConsentDecisionService.METRIC_CACHE_MISS) - cacheMissesBefore)
                .isZero();
        assertThat(timerCount(ConsentDecisionService.METRIC_EVALUATE_LATENCY, "ALLOW", "hit") - allowHitCountBefore)
                .isEqualTo(totalWarmCalls);

        // Verify all PDP meters are registered in Spring's MeterRegistry with zero PII in tags.
        List<Meter> pdpMeters = meterRegistry.getMeters().stream()
                .filter(m -> m.getId().getName().startsWith("evpnc.decision."))
                .toList();
        assertThat(pdpMeters).isNotEmpty();
        assertThat(pdpMeters)
                .flatExtracting(m -> m.getId().getTags())
                .noneMatch(tag -> tag.getValue().contains("drv_scale_")
                        || tag.getValue().contains(TENANT));
    }

    @Test
    void eventFedRevocationAndSafeguardInvalidationFailClosedAndEmitMetrics() throws Exception {
        UUID safeguardId = UUID.randomUUID();
        UUID grantId = UUID.randomUUID();
        UUID secondGrantId = UUID.randomUUID();
        Instant now = Instant.now();

        postProjection("/v1/projections/safeguards", Map.ofEntries(
                Map.entry("safeguardId", safeguardId.toString()),
                Map.entry("tenantId", TENANT),
                Map.entry("version", 1),
                Map.entry("hubId", HUB),
                Map.entry("destinationCountry", "DE"),
                Map.entry("mechanism", "KVKK_STANDARD_CONTRACT"),
                Map.entry("status", "ACTIVE"),
                Map.entry("boardNotificationRef", "KVKK-SCC-2026-CON13"),
                Map.entry("effectiveFrom", now.minusSeconds(60).toString()),
                Map.entry("expiresAt", now.plusSeconds(3600).toString()),
                Map.entry("updatedAt", now.toString())));

        postProjection("/v1/projections/grants", Map.ofEntries(
                Map.entry("grantId", grantId.toString()),
                Map.entry("tenantId", TENANT),
                Map.entry("version", 1),
                Map.entry("driverRef", "drv_event_001"),
                Map.entry("hubId", HUB),
                Map.entry("purposes", Set.of(PURPOSE)),
                Map.entry("dataCategories", Set.of("TOKEN_UID")),
                Map.entry("status", "ACTIVE"),
                Map.entry("safeguardId", safeguardId.toString()),
                Map.entry("grantedAt", now.minusSeconds(30).toString()),
                Map.entry("expiresAt", now.plusSeconds(3600).toString()),
                Map.entry("updatedAt", now.toString())));

        postProjection("/v1/projections/grants", Map.ofEntries(
                Map.entry("grantId", secondGrantId.toString()),
                Map.entry("tenantId", TENANT),
                Map.entry("version", 1),
                Map.entry("driverRef", "drv_event_002"),
                Map.entry("hubId", HUB),
                Map.entry("purposes", Set.of(PURPOSE)),
                Map.entry("dataCategories", Set.of("TOKEN_UID")),
                Map.entry("status", "ACTIVE"),
                Map.entry("safeguardId", safeguardId.toString()),
                Map.entry("grantedAt", now.minusSeconds(30).toString()),
                Map.entry("expiresAt", now.plusSeconds(3600).toString()),
                Map.entry("updatedAt", now.toString())));

        // Populate cache for both drivers.
        String driver1Body = evalPayload("drv_event_001", "TOKEN_UID", "corr-ev-1");
        String driver2Body = evalPayload("drv_event_002", "TOKEN_UID", "corr-ev-2");
        for (String body : List.of(driver1Body, driver2Body)) {
            mockMvc.perform(post("/v1/decisions/evaluate")
                            .header("Authorization", "Bearer " + bearerToken)
                            .header("X-Tenant-Id", TENANT)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(body))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.outcome").value("ALLOW"))
                    .andExpect(jsonPath("$.cacheHit").value(false));
            mockMvc.perform(post("/v1/decisions/evaluate")
                            .header("Authorization", "Bearer " + bearerToken)
                            .header("X-Tenant-Id", TENANT)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(body))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.outcome").value("ALLOW"))
                    .andExpect(jsonPath("$.cacheHit").value(true));
        }

        double categoryDenyBefore = failClosedCount(DecisionReasonCode.DATA_CATEGORY_NOT_CONSENTED);
        double revokeDenyBefore = failClosedCount(DecisionReasonCode.GRANT_REVOKED);
        double safeguardDenyBefore = failClosedCount(DecisionReasonCode.SAFEGUARD_SUSPENDED);

        // RC-GATE-003: unconsented category fails closed and is never cached.
        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(evalPayload("drv_event_001", "CDR_SETTLEMENT_DATA", "corr-ev-cat")))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.outcome").value("DENY"))
                .andExpect(jsonPath("$.failClosed").value(true))
                .andExpect(jsonPath("$.reasonCode").value("DATA_CATEGORY_NOT_CONSENTED"));

        // Event-fed revocation evicts cached ALLOW immediately.
        postProjection("/v1/projections/grants", Map.ofEntries(
                Map.entry("grantId", grantId.toString()),
                Map.entry("tenantId", TENANT),
                Map.entry("version", 2),
                Map.entry("driverRef", "drv_event_001"),
                Map.entry("hubId", HUB),
                Map.entry("purposes", Set.of(PURPOSE)),
                Map.entry("dataCategories", Set.of("TOKEN_UID")),
                Map.entry("status", "REVOKED"),
                Map.entry("safeguardId", safeguardId.toString()),
                Map.entry("grantedAt", now.minusSeconds(30).toString()),
                Map.entry("expiresAt", now.plusSeconds(3600).toString()),
                Map.entry("revokedAt", now.toString()),
                Map.entry("updatedAt", now.toString())));

        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(driver1Body))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.outcome").value("DENY"))
                .andExpect(jsonPath("$.failClosed").value(true))
                .andExpect(jsonPath("$.cacheHit").value(false))
                .andExpect(jsonPath("$.reasonCode").value("GRANT_REVOKED"));

        // Event-fed safeguard suspension evicts cached ALLOW for remaining hub drivers immediately.
        postProjection("/v1/projections/safeguards", Map.ofEntries(
                Map.entry("safeguardId", safeguardId.toString()),
                Map.entry("tenantId", TENANT),
                Map.entry("version", 2),
                Map.entry("hubId", HUB),
                Map.entry("destinationCountry", "DE"),
                Map.entry("mechanism", "KVKK_STANDARD_CONTRACT"),
                Map.entry("status", "SUSPENDED"),
                Map.entry("boardNotificationRef", "KVKK-SCC-2026-CON13"),
                Map.entry("effectiveFrom", now.minusSeconds(60).toString()),
                Map.entry("expiresAt", now.plusSeconds(3600).toString()),
                Map.entry("updatedAt", now.toString())));

        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(driver2Body))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.outcome").value("DENY"))
                .andExpect(jsonPath("$.failClosed").value(true))
                .andExpect(jsonPath("$.cacheHit").value(false))
                .andExpect(jsonPath("$.reasonCode").value("SAFEGUARD_SUSPENDED"));

        assertThat(failClosedCount(DecisionReasonCode.DATA_CATEGORY_NOT_CONSENTED) - categoryDenyBefore)
                .isEqualTo(1.0d);
        assertThat(failClosedCount(DecisionReasonCode.GRANT_REVOKED) - revokeDenyBefore)
                .isEqualTo(1.0d);
        assertThat(failClosedCount(DecisionReasonCode.SAFEGUARD_SUSPENDED) - safeguardDenyBefore)
                .isEqualTo(1.0d);
    }

    private void postProjection(String path, Map<String, Object> payload) throws Exception {
        mockMvc.perform(post(path)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(payload)))
                .andExpect(status().isAccepted());
    }

    private String evalPayload(String driverRef, String category, String correlationId) throws Exception {
        return objectMapper.writeValueAsString(Map.of(
                "driverRef", driverRef,
                "hubId", HUB,
                "purposeCode", PURPOSE,
                "requestedDataCategories", Set.of(category),
                "correlationId", correlationId));
    }

    private double counterValue(String name) {
        Counter counter = meterRegistry.find(name).counter();
        return counter == null ? 0.0d : counter.count();
    }

    private double failClosedCount(DecisionReasonCode reason) {
        Counter counter = meterRegistry.find(ConsentDecisionService.METRIC_FAIL_CLOSED)
                .tag("reason", reason.name())
                .counter();
        return counter == null ? 0.0d : counter.count();
    }

    private long timerCount(String name, String outcome, String cacheMode) {
        Timer timer = meterRegistry.find(name)
                .tag("outcome", outcome)
                .tag("cache", cacheMode)
                .timer();
        return timer == null ? 0L : timer.count();
    }

    private static double percentile95Ms(long[] latenciesNanos) {
        long[] copy = Arrays.copyOf(latenciesNanos, latenciesNanos.length);
        Arrays.sort(copy);
        int idx = (int) Math.ceil(0.95d * copy.length) - 1;
        return copy[idx] / 1_000_000.0d;
    }
}
