package com.evpnc.consent.decision.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
class DecisionApiIntegrationTest {

    private static final String TENANT = "tr-evpnc-emsp-01";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private ConsentReadModelStore readModelStore;

    @Autowired
    private AsyncDecisionAuditSink auditSink;

    @Autowired
    private LocalOidcIssuerService localIssuerService;

    private String bearerToken;

    @BeforeEach
    void resetState() {
        readModelStore.clear();
        auditSink.clear();
        bearerToken = localIssuerService.authenticateAndIssue(
                "operator", "local-dev-operator-pass", TENANT, "http://localhost")
                .orElseThrow()
                .accessToken();
    }

    @Test
    void ingestsProjectionsEvaluatesAllowThenDeniesOnRevocation() throws Exception {
        UUID safeguardId = UUID.randomUUID();
        UUID grantId = UUID.randomUUID();
        Instant now = Instant.now();

        Map<String, Object> safeguardReq = Map.ofEntries(
                Map.entry("safeguardId", safeguardId.toString()),
                Map.entry("tenantId", TENANT),
                Map.entry("version", 1),
                Map.entry("hubId", "hubject"),
                Map.entry("destinationCountry", "DE"),
                Map.entry("mechanism", "KVKK_STANDARD_CONTRACT"),
                Map.entry("status", "ACTIVE"),
                Map.entry("boardNotificationRef", "KVKK-SCC-2026-0042"),
                Map.entry("effectiveFrom", now.minusSeconds(60).toString()),
                Map.entry("expiresAt", now.plusSeconds(3600).toString()),
                Map.entry("updatedAt", now.toString()));

        mockMvc.perform(post("/v1/projections/safeguards")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(safeguardReq)))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("ACTIVE"));

        Map<String, Object> grantReq = Map.ofEntries(
                Map.entry("grantId", grantId.toString()),
                Map.entry("tenantId", TENANT),
                Map.entry("version", 1),
                Map.entry("driverRef", "drv_integration_001"),
                Map.entry("hubId", "hubject"),
                Map.entry("purposes", Set.of("ROAMING_TOKEN_SYNC")),
                Map.entry("dataCategories", Set.of("TOKEN_UID", "EMAID_CONTRACT_REF")),
                Map.entry("status", "ACTIVE"),
                Map.entry("safeguardId", safeguardId.toString()),
                Map.entry("grantedAt", now.minusSeconds(30).toString()),
                Map.entry("expiresAt", now.plusSeconds(3600).toString()),
                Map.entry("updatedAt", now.toString()));

        mockMvc.perform(post("/v1/projections/grants")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(grantReq)))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("ACTIVE"));

        Map<String, Object> evalReq = Map.of(
                "driverRef", "drv_integration_001",
                "hubId", "hubject",
                "purposeCode", "ROAMING_TOKEN_SYNC",
                "requestedDataCategories", Set.of("TOKEN_UID"),
                "correlationId", "corr-int-allow-01");

        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(evalReq)))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Correlation-Id", "corr-int-allow-01"))
                .andExpect(jsonPath("$.outcome").value("ALLOW"))
                .andExpect(jsonPath("$.failClosed").value(false))
                .andExpect(jsonPath("$.reasonCode").value("GRANT_AND_SAFEGUARD_VALID"));

        // Revoke grant via projection endpoint and verify immediate DENY.
        Map<String, Object> revokedGrant = Map.ofEntries(
                Map.entry("grantId", grantId.toString()),
                Map.entry("tenantId", TENANT),
                Map.entry("version", 2),
                Map.entry("driverRef", "drv_integration_001"),
                Map.entry("hubId", "hubject"),
                Map.entry("purposes", Set.of("ROAMING_TOKEN_SYNC")),
                Map.entry("dataCategories", Set.of("TOKEN_UID", "EMAID_CONTRACT_REF")),
                Map.entry("status", "REVOKED"),
                Map.entry("safeguardId", safeguardId.toString()),
                Map.entry("grantedAt", now.minusSeconds(30).toString()),
                Map.entry("expiresAt", now.plusSeconds(3600).toString()),
                Map.entry("revokedAt", now.toString()),
                Map.entry("updatedAt", now.toString()));

        mockMvc.perform(post("/v1/projections/grants")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(revokedGrant)))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.status").value("REVOKED"));

        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(evalReq)))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.outcome").value("DENY"))
                .andExpect(jsonPath("$.failClosed").value(true))
                .andExpect(jsonPath("$.reasonCode").value("GRANT_REVOKED"));

        long deadline = System.currentTimeMillis() + 2000;
        while (auditSink.totalPublishedCount() < 2 && System.currentTimeMillis() < deadline) {
            Thread.sleep(10);
        }
        assertThat(auditSink.totalPublishedCount()).isGreaterThanOrEqualTo(2);
    }

    @Test
    void returnsProblemDetailForMissingHeaderAndTenantMismatch() throws Exception {
        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + bearerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"driverRef\":\"drv_x\",\"hubId\":\"hubject\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("MISSING_HEADER"))
                .andExpect(jsonPath("$.status").value(400));

        Map<String, Object> mismatchSafeguard = Map.ofEntries(
                Map.entry("safeguardId", UUID.randomUUID().toString()),
                Map.entry("tenantId", "other-tenant-02"),
                Map.entry("version", 1),
                Map.entry("hubId", "hubject"),
                Map.entry("destinationCountry", "DE"),
                Map.entry("mechanism", "KVKK_STANDARD_CONTRACT"),
                Map.entry("status", "ACTIVE"),
                Map.entry("boardNotificationRef", "KVKK-SCC-2026-0042"),
                Map.entry("effectiveFrom", Instant.now().minusSeconds(60).toString()),
                Map.entry("expiresAt", Instant.now().plusSeconds(3600).toString()),
                Map.entry("updatedAt", Instant.now().toString()));

        mockMvc.perform(post("/v1/projections/safeguards")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(mismatchSafeguard)))
                .andExpect(status().isForbidden())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.code").value("TENANT_MISMATCH"));
    }
}
