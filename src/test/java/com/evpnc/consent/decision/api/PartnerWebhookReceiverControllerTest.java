package com.evpnc.consent.decision.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import java.time.Clock;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
// Spring Boot 4.1.2 ships Jackson 3 under tools.jackson.databind (verified by ./gradlew check)
import tools.jackson.databind.JsonNode;
// Spring Boot 4.1.2 ships Jackson 3 under tools.jackson.databind (verified by ./gradlew check)
import tools.jackson.databind.ObjectMapper;

/**
 * Tests for {@link PartnerWebhookReceiverController} verifying fail-closed auth, tenant isolation,
 * allowlist enforcement, and idempotent dry-run acknowledgements.
 */
@SpringBootTest(properties = {
        "evpnc.partner.receiver.enabled=true",
        "evpnc.partner.receiver.allowlist=hubject"
})
@AutoConfigureMockMvc
class PartnerWebhookReceiverControllerTest {

    private static final String TENANT = "tr-evpnc-emsp-01";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private LocalOidcIssuerService localIssuerService;

    private String bearerToken;

    @BeforeEach
    void setUpToken() {
        bearerToken = localIssuerService.authenticateAndIssue(
                "operator", "local-dev-operator-pass", TENANT, "http://localhost")
                .orElseThrow()
                .accessToken();
    }

    @Test
    void enforcesBearerAuthTenantMatchAllowlistAndIdempotentDryRunAck() throws Exception {
        UUID taskId = UUID.randomUUID();
        UUID grantId = UUID.randomUUID();
        String payload = """
                {
                  "taskId": "%s",
                  "tenantId": "%s",
                  "grantId": "%s",
                  "hubId": "hubject",
                  "purposeCode": "CHARGING-AUTHORISATION",
                  "reasonCode": "USER_WITHDREW_CONSENT"
                }
                """.formatted(taskId, TENANT, grantId);

        // 1. Missing Bearer JWT -> 401
        mockMvc.perform(post("/v1/partner-webhooks/hubject/revocations")
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", org.hamcrest.Matchers.containsString("Bearer")));

        // 2. Body tenantId != X-Tenant-Id -> 403 TENANT_MISMATCH
        String mismatchPayload = """
                {
                  "taskId": "%s",
                  "tenantId": "other-tenant-99",
                  "grantId": "%s"
                }
                """.formatted(taskId, grantId);
        mockMvc.perform(post("/v1/partner-webhooks/hubject/revocations")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mismatchPayload))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("TENANT_MISMATCH"));

        // 3. Non-allowlisted partner (gireve) -> 503 PARTNER_NOT_ALLOWLISTED
        mockMvc.perform(post("/v1/partner-webhooks/gireve/revocations")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("PARTNER_NOT_ALLOWLISTED"));

        // 4. Allowlisted partner (hubject) -> 202 Accepted and idempotent re-delivery
        MvcResult first = mockMvc.perform(post("/v1/partner-webhooks/hubject/revocations")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.mode").value("dry-run"))
                .andExpect(jsonPath("$.status").value("ACKNOWLEDGED"))
                .andExpect(jsonPath("$.partnerId").value("hubject"))
                .andExpect(jsonPath("$.ackReference").value("dryrun-hubject-" + taskId))
                .andReturn();

        MvcResult second = mockMvc.perform(post("/v1/partner-webhooks/HUBJECT/revocations")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isAccepted())
                .andReturn();

        JsonNode firstJson = objectMapper.readTree(first.getResponse().getContentAsString());
        JsonNode secondJson = objectMapper.readTree(second.getResponse().getContentAsString());
        assertThat(secondJson.get("ackReference").asString())
                .isEqualTo(firstJson.get("ackReference").asString());
        assertThat(secondJson.get("receivedAt").asString())
                .isEqualTo(firstJson.get("receivedAt").asString());

        // 5. Missing taskId and grantId -> 400 INVALID_WEBHOOK_PAYLOAD
        mockMvc.perform(post("/v1/partner-webhooks/hubject/revocations")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"tenantId\":\"" + TENANT + "\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_WEBHOOK_PAYLOAD"));
    }

    @Test
    void rejectsBlankTenantHeaderAndDisabledReceiver() throws Exception {
        PartnerWebhookReceiverController disabled = new PartnerWebhookReceiverController(
                Clock.systemUTC(), false, "hubject");
        MockMvc standalone = MockMvcBuilders.standaloneSetup(disabled)
                .setControllerAdvice(new DecisionExceptionHandler(Clock.systemUTC()))
                .build();

        standalone.perform(post("/v1/partner-webhooks/hubject/revocations")
                        .header("X-Tenant-Id", "  ")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("TENANT_HEADER_BLANK"));

        standalone.perform(post("/v1/partner-webhooks/hubject/revocations")
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"grantId\":\"" + UUID.randomUUID() + "\"}"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.code").value("PARTNER_RECEIVER_DISABLED"));
    }
}
