package com.evpnc.consent.decision.perf;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import java.time.Instant;
import java.util.Arrays;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

/**
 * Verifies RC-NFR-001 throughput and p95 <= 50 ms latency budget across 2,000 PDP evaluations.
 */
@SpringBootTest
@AutoConfigureMockMvc
class DecisionThroughputTest {

    private static final int WARMUP_EVALS = 100;
    private static final int MEASURED_EVALS = 2000;
    private static final double P95_BUDGET_MS = 50.0d;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ConsentReadModelStore readModelStore;

    @Autowired
    private AsyncDecisionAuditSink auditSink;

    @Autowired
    private LocalOidcIssuerService localIssuerService;

    private String bearerToken;

    @BeforeEach
    void seedReadModel() {
        readModelStore.clear();
        auditSink.clear();
        bearerToken = localIssuerService.authenticateAndIssue(
                "operator", "local-dev-operator-pass", "tr-evpnc-emsp-01", "http://localhost")
                .orElseThrow()
                .accessToken();
        Instant now = Instant.now();
        UUID safeguardId = UUID.randomUUID();
        readModelStore.upsertSafeguard(new SafeguardProjection(
                safeguardId,
                "tr-evpnc-emsp-01",
                1L,
                "hubject",
                "DE",
                "KVKK_STANDARD_CONTRACT",
                SafeguardStatus.ACTIVE,
                "KVKK-SCC-2026-0042",
                now.minusSeconds(60),
                now.plusSeconds(3600),
                now));
        readModelStore.upsertGrant(new GrantProjection(
                UUID.randomUUID(),
                "tr-evpnc-emsp-01",
                1L,
                "drv_perf_001",
                "hubject",
                Set.of("ROAMING_TOKEN_SYNC"),
                Set.of("TOKEN_UID", "EMAID_CONTRACT_REF"),
                GrantStatus.ACTIVE,
                safeguardId,
                now.minusSeconds(60),
                now.plusSeconds(3600),
                null,
                now));
    }

    @Test
    void twoThousandEvaluationsMeetP95LatencySlo() throws Exception {
        String body = """
                {
                  "driverRef": "drv_perf_001",
                  "hubId": "hubject",
                  "purposeCode": "ROAMING_TOKEN_SYNC",
                  "requestedDataCategories": ["TOKEN_UID"],
                  "correlationId": "corr-perf-check-0001"
                }
                """;

        for (int i = 0; i < WARMUP_EVALS; i++) {
            mockMvc.perform(post("/v1/decisions:evaluate")
                            .header("Authorization", "Bearer " + bearerToken)
                            .header("X-Tenant-Id", "tr-evpnc-emsp-01")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(body))
                    .andExpect(status().isOk());
        }

        long[] latenciesNanos = new long[MEASURED_EVALS];
        for (int i = 0; i < MEASURED_EVALS; i++) {
            long start = System.nanoTime();
            mockMvc.perform(post("/v1/decisions:evaluate")
                            .header("Authorization", "Bearer " + bearerToken)
                            .header("X-Tenant-Id", "tr-evpnc-emsp-01")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(body))
                    .andExpect(status().isOk());
            latenciesNanos[i] = System.nanoTime() - start;
        }

        Arrays.sort(latenciesNanos);
        int p95Index = (int) Math.ceil(0.95d * MEASURED_EVALS) - 1;
        double p95Ms = latenciesNanos[p95Index] / 1_000_000.0d;
        assertThat(p95Ms).isLessThanOrEqualTo(P95_BUDGET_MS);
    }
}
