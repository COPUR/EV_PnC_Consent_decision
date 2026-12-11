package com.evpnc.consent.decision.journey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.persistence.PostgresRedisConsentStore;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import com.evpnc.consent.decision.session.SessionCaptureService;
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
 * End-to-end MockMvc journey test for {@code EV-J4-CAPTURE} (CON-49):
 * verifies real RS256 Bearer JWT auth, Operator Console EV-J4 section, single-invoice capture,
 * declined capture pre-auth release with zero invoice, and timeout/duplicate CDR no-double-bill.
 */
@SpringBootTest
@AutoConfigureMockMvc
class EvJ4CaptureJourneyTest {

    private static final String TENANT = "tr-evpnc-emsp-01";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private ConsentReadModelStore readModelStore;

    @Autowired
    private PostgresRedisConsentStore consentStore;

    @Autowired
    private SessionCaptureService sessionCaptureService;

    @Autowired
    private AsyncDecisionAuditSink auditSink;

    private String jwt;

    @BeforeEach
    void setUp() throws Exception {
        readModelStore.clear();
        consentStore.clearLocal();
        sessionCaptureService.clearLocal();
        auditSink.clear();

        MvcResult tokenRes = mockMvc.perform(post("/oauth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"operator\",\"password\":\"local-dev-operator-pass\","
                                + "\"tenant_id\":\"tr-evpnc-emsp-01\"}"))
                .andExpect(status().isOk())
                .andReturn();
        jwt = objectMapper.readTree(tokenRes.getResponse().getContentAsString())
                .get("access_token").asString();
    }

    private void seedSafeguardAndGrant(String driverRef, long spendCapMinor) throws Exception {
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
                Map.entry("boardNotificationRef", "KVKK-SCC-2026-0049"),
                Map.entry("effectiveFrom", now.minusSeconds(60).toString()),
                Map.entry("expiresAt", now.plusSeconds(3600).toString()),
                Map.entry("updatedAt", now.toString()));
        mockMvc.perform(post("/v1/projections/safeguards")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(safeguardReq)))
                .andExpect(status().isAccepted());

        Map<String, Object> grantReq = Map.of(
                "driverRef", driverRef,
                "hubId", "hubject",
                "purposeCode", "CHARGING_AUTHORISATION",
                "dataCategories", Set.of("EMAID_CONTRACT_REF", "TOKEN_UID"),
                "safeguardId", safeguardId.toString(),
                "emaid", "TR*EMS*C0049*1",
                "spendCapMinor", spendCapMinor);
        mockMvc.perform(post("/v1/grants")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(grantReq)))
                .andExpect(status().isCreated());
    }

    @Test
    void operatorConsoleExposesEvJ4SectionAndAuthGuardsRejectUnauthenticatedSessions() throws Exception {
        mockMvc.perform(get("/operator/"))
                .andExpect(status().isOk())
                .andExpect(result -> assertThat(result.getResponse().getContentAsString())
                        .contains("evj4-section", "evj4-preauth-btn", "evj4-capture-btn",
                                "evj4-decline-btn", "evj4-replay-btn"));

        mockMvc.perform(post("/v1/sessions/pre-authorize")
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"driverRef\":\"drv_unauth\",\"amountMinor\":1000}"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.containsString("Bearer")));

        mockMvc.perform(get("/v1/sessions/" + UUID.randomUUID())
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT))
                .andExpect(status().isNotFound());
    }

    @Test
    void consentedSessionCapturedOnceDeclineReleasesPreAuthAndTimeoutDuplicateCdrNeverDoubleBills()
            throws Exception {
        // Scenario 1: Happy path -> pre-auth -> capture -> single invoice + duplicate CDR replay
        String drvHappy = "drv_evj4_happy";
        seedSafeguardAndGrant(drvHappy, 100_000L);

        Map<String, Object> preReq = Map.of(
                "driverRef", drvHappy,
                "hubId", "hubject",
                "emaid", "TR*EMS*C0049*1",
                "purposeCode", "CHARGING_AUTHORISATION",
                "requestedDataCategories", Set.of("EMAID_CONTRACT_REF"),
                "amountMinor", 39_000L,
                "currency", "TRY");

        MvcResult preRes = mockMvc.perform(post("/v1/sessions/pre-authorize")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "idem-j4-pre-1")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(preReq)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.sessionState").value("PRE_AUTHORIZED"))
                .andExpect(jsonPath("$.invoiceCount").value(0))
                .andReturn();
        String session1 = objectMapper.readTree(preRes.getResponse().getContentAsString())
                .get("sessionId").asString();

        // Pre-auth idempotent replay returns 200 OK with same sessionId.
        mockMvc.perform(post("/v1/sessions/pre-authorize")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "idem-j4-pre-1")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(preReq)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionId").value(session1))
                .andExpect(jsonPath("$.idempotentReplay").value(true));

        // Simulate provider timeout first -> 504, no invoice, pre-auth stays intact.
        mockMvc.perform(post("/v1/sessions/" + session1 + "/capture")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "idem-j4-cap-1")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"cdrId\":\"CDR-EVJ4-001\",\"capturedAmountMinor\":39000,"
                                + "\"providerOutcome\":\"TIMEOUT\"}"))
                .andExpect(status().isGatewayTimeout())
                .andExpect(jsonPath("$.code").value("CAPTURE_PROVIDER_TIMEOUT"));

        // Retry after timeout with same CDR & Idempotency-Key -> captured and invoiced once.
        MvcResult capRes = mockMvc.perform(post("/v1/sessions/" + session1 + "/capture")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "idem-j4-cap-1")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"cdrId\":\"CDR-EVJ4-001\",\"capturedAmountMinor\":39000,"
                                + "\"providerOutcome\":\"CAPTURED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionState").value("CAPTURED"))
                .andExpect(jsonPath("$.invoiceCount").value(1))
                .andExpect(jsonPath("$.invoiceRef").isNotEmpty())
                .andExpect(jsonPath("$.idempotentReplay").value(false))
                .andReturn();
        JsonNode capJson = objectMapper.readTree(capRes.getResponse().getContentAsString());
        String invoiceRef = capJson.get("invoiceRef").asString();
        assertThat(consentStore.currentSpentMinor(TENANT, drvHappy)).isEqualTo(39_000L);

        // Duplicate CDR arrives later -> idempotent replay, identical invoiceRef, no double-bill.
        mockMvc.perform(post("/v1/sessions/" + session1 + "/capture")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "idem-j4-cap-dup")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"cdrId\":\"CDR-EVJ4-001\",\"capturedAmountMinor\":39000,"
                                + "\"providerOutcome\":\"CAPTURED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionState").value("CAPTURED"))
                .andExpect(jsonPath("$.invoiceRef").value(invoiceRef))
                .andExpect(jsonPath("$.invoiceCount").value(1))
                .andExpect(jsonPath("$.idempotentReplay").value(true));
        assertThat(consentStore.currentSpentMinor(TENANT, drvHappy)).isEqualTo(39_000L);

        // GET session reflects single captured state.
        mockMvc.perform(get("/v1/sessions/" + session1)
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionState").value("CAPTURED"))
                .andExpect(jsonPath("$.invoiceRef").value(invoiceRef))
                .andExpect(jsonPath("$.invoiceCount").value(1));

        // Scenario 2: Declined capture releases pre-auth with no invoice and restores spend cap.
        String drvDecline = "drv_evj4_decline";
        seedSafeguardAndGrant(drvDecline, 100_000L);
        Map<String, Object> preDecReq = Map.of(
                "driverRef", drvDecline,
                "hubId", "hubject",
                "amountMinor", 55_000L,
                "currency", "TRY");
        MvcResult preDecRes = mockMvc.perform(post("/v1/sessions/pre-authorize")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(preDecReq)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.sessionState").value("PRE_AUTHORIZED"))
                .andReturn();
        String session2 = objectMapper.readTree(preDecRes.getResponse().getContentAsString())
                .get("sessionId").asString();
        assertThat(consentStore.currentSpentMinor(TENANT, drvDecline)).isEqualTo(55_000L);

        mockMvc.perform(post("/v1/sessions/" + session2 + "/capture")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"cdrId\":\"CDR-EVJ4-DECLINE\",\"capturedAmountMinor\":55000,"
                                + "\"providerOutcome\":\"DECLINED\",\"declineReason\":\"CARD_DECLINED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionState").value("RELEASED"))
                .andExpect(jsonPath("$.releasedAmountMinor").value(55_000))
                .andExpect(jsonPath("$.invoiceCount").value(0))
                .andExpect(jsonPath("$.invoiceRef").value(org.hamcrest.Matchers.nullValue()));
        assertThat(consentStore.currentSpentMinor(TENANT, drvDecline)).isZero();

        // Explicit release endpoint is idempotent on already-released session.
        mockMvc.perform(post("/v1/sessions/" + session2 + "/release")
                        .header("Authorization", "Bearer " + jwt)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"IDEMPOTENT_CHECK\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionState").value("RELEASED"))
                .andExpect(jsonPath("$.idempotentReplay").value(true));
        assertThat(consentStore.currentSpentMinor(TENANT, drvDecline)).isZero();
    }
}
