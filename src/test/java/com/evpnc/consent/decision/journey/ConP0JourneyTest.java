package com.evpnc.consent.decision.journey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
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
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Failing-first P0 journey test covering same-origin operator entry, local OIDC RS256 issuer,
 * Bearer JWT authentication/authorization, consented session + signed ISO/IEC TS 27560 receipt,
 * and canonical/alias PDP evaluation ({@code /v1/decisions/evaluate} and {@code :evaluate}).
 */
@SpringBootTest
@AutoConfigureMockMvc
class ConP0JourneyTest {

    private static final String TENANT = "tr-evpnc-emsp-01";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private ConsentReadModelStore readModelStore;

    @Autowired
    private AsyncDecisionAuditSink auditSink;

    @BeforeEach
    void resetState() {
        readModelStore.clear();
        auditSink.clear();
    }

    @Test
    void rootRedirectsSameOriginToOperatorConsoleAndLocalOidcDiscoveryIsAvailable() throws Exception {
        mockMvc.perform(get("/"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/operator/"));

        mockMvc.perform(get("/operator/"))
                .andExpect(status().isOk())
                .andExpect(result -> assertThat(result.getResponse().getContentAsString())
                        .contains("EV PnC Consent Operator"));

        MvcResult discoveryResult = mockMvc.perform(get("/.well-known/openid-configuration"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issuer").isNotEmpty())
                .andExpect(jsonPath("$.jwks_uri").isNotEmpty())
                .andExpect(jsonPath("$.token_endpoint").isNotEmpty())
                .andReturn();

        JsonNode discovery = objectMapper.readTree(discoveryResult.getResponse().getContentAsString());
        assertThat(discovery.get("jwks_uri").asString()).endsWith("/jwks.json");

        mockMvc.perform(get("/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].alg").value("RS256"));
    }

    @Test
    void protectedEndpointsRejectUnauthenticatedAndForgedTokensAndAllowP0ConsentedSessionFlow() throws Exception {
        String evalPayload = """
                {
                  "driverRef": "drv_p0_001",
                  "hubId": "hubject",
                  "purposeCode": "CHARGING_AUTHORISATION",
                  "requestedDataCategories": ["EMAID_CONTRACT_REF"],
                  "correlationId": "corr-p0-unauth"
                }
                """;

        // 1. Missing Bearer token -> 401 with WWW-Authenticate header
        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(evalPayload))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.containsString("Bearer")));

        // 2. Wrong password -> 401
        mockMvc.perform(post("/oauth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"operator\",\"password\":\"wrong-secret\"}"))
                .andExpect(status().isUnauthorized());

        // 3. Valid local-issuer credentials -> Bearer JWT
        MvcResult tokenRes = mockMvc.perform(post("/oauth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"operator\",\"password\":\"local-dev-operator-pass\","
                                + "\"tenant_id\":\"tr-evpnc-emsp-01\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andReturn();

        String jwt = objectMapper.readTree(tokenRes.getResponse().getContentAsString())
                .get("access_token").asString();

        // 4. Tenant mismatch between JWT tenant_id and X-Tenant-Id -> 403
        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", "other-tenant-99")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(evalPayload))
                .andExpect(status().isForbidden());

        // 5. Register safeguard
        UUID safeguardId = UUID.randomUUID();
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
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(safeguardReq)))
                .andExpect(status().isAccepted());

        // 6. Grant consent + verify ISO/IEC TS 27560 ES256 signed receipt
        Map<String, Object> grantReq = Map.of(
                "driverRef", "drv_p0_001",
                "hubId", "hubject",
                "purposeCode", "CHARGING_AUTHORISATION",
                "dataCategories", Set.of("EMAID_CONTRACT_REF", "TOKEN_UID"),
                "safeguardId", safeguardId.toString(),
                "emaid", "TR*EMS*C0001*1",
                "spendCapMinor", 150000L);

        MvcResult grantRes = mockMvc.perform(post("/v1/grants")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(grantReq)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.grantId").isNotEmpty())
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andReturn();

        String grantId = objectMapper.readTree(grantRes.getResponse().getContentAsString())
                .get("grantId").asString();

        mockMvc.perform(get("/v1/grants/" + grantId + "/receipt")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.schema").value("ISO/IEC TS 27560"))
                .andExpect(jsonPath("$.alg").value("ES256"))
                .andExpect(jsonPath("$.receiptJws").isNotEmpty());

        // 7. Evaluate PDP on BOTH canonical /v1/decisions/evaluate and alias /v1/decisions:evaluate
        for (String path : new String[] {"/v1/decisions/evaluate", "/v1/decisions:evaluate"}) {
            mockMvc.perform(post(path)
                            .header("Authorization", "Bearer " + jwt)
                            .header("X-Tenant-Id", TENANT)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(evalPayload))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.outcome").value("ALLOW"))
                    .andExpect(jsonPath("$.failClosed").value(false))
                    .andExpect(jsonPath("$.reasonCode").value("GRANT_AND_SAFEGUARD_VALID"));
        }

        // 8. Authorize & capture consented charging session
        Map<String, Object> sessionReq = Map.of(
                "driverRef", "drv_p0_001",
                "hubId", "hubject",
                "emaid", "TR*EMS*C0001*1",
                "purposeCode", "CHARGING_AUTHORISATION",
                "requestedDataCategories", Set.of("EMAID_CONTRACT_REF"),
                "amountMinor", 39000L,
                "currency", "TRY");

        mockMvc.perform(post("/v1/sessions/authorize")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(sessionReq)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.decisionOutcome").value("ALLOW"))
                .andExpect(jsonPath("$.sessionState").value("CAPTURED"))
                .andExpect(jsonPath("$.grantId").value(grantId))
                .andExpect(jsonPath("$.receiptJws").isNotEmpty());
    }
}
