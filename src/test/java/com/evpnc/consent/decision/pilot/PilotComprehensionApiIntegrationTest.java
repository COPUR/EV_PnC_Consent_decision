package com.evpnc.consent.decision.pilot;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.ObjectMapper;

/**
 * Acceptance and integration tests for CON-19 ([K-13] Pilot readiness: comprehension test with 20 drivers).
 */
@SpringBootTest
@AutoConfigureMockMvc
class PilotComprehensionApiIntegrationTest {

    private static final String TENANT = "tr-evpnc-emsp-01";
    private static final String ENDPOINT = "/v1/pilot/comprehension-tests";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private LocalOidcIssuerService localIssuerService;

    @Autowired
    private PilotComprehensionService comprehensionService;

    private String bearerToken;

    @BeforeEach
    void setUp() {
        comprehensionService.clear();
        bearerToken = localIssuerService.authenticateAndIssue(
                "operator", "local-dev-operator-pass", TENANT, "http://localhost")
                .orElseThrow()
                .accessToken();
    }

    @Test
    void gherkinFeatureFileExistsForCon19() throws Exception {
        Path featurePath = Path.of("features/backlog/con_19.feature");
        assertThat(Files.isRegularFile(featurePath)).isTrue();
        String content = Files.readString(featurePath, StandardCharsets.UTF_8);
        assertThat(content).contains("@CON-19", "T-RC-16", "20", "80");
    }

    @Test
    void happyPathRecords20DriverComprehensionTestWithAtLeast80PercentAccuracy() throws Exception {
        ComprehensionTestRequest payload = PilotComprehensionServiceTest.buildCohort(
                "cohort-api-pass", "notice-v2026.1", 20, 84);

        MvcResult created = mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "con19-happy-001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(payload)))
                .andExpect(status().isCreated())
                .andExpect(header().exists("Location"))
                .andExpect(jsonPath("$.evidenceCode").value("T-RC-16"))
                .andExpect(jsonPath("$.workflowId").value(PilotComprehensionService.WORKFLOW_ID))
                .andExpect(jsonPath("$.driverCount").value(20))
                .andExpect(jsonPath("$.accuracyPercent").value(84.0))
                .andExpect(jsonPath("$.gateStatus").value("PASSED"))
                .andReturn();

        @SuppressWarnings("unchecked")
        Map<String, Object> body = objectMapper.readValue(
                created.getResponse().getContentAsString(), Map.class);
        String runId = String.valueOf(body.get("runId"));

        mockMvc.perform(get(ENDPOINT + "/" + runId)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runId").value(runId))
                .andExpect(jsonPath("$.gateStatus").value("PASSED"));

        mockMvc.perform(get(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1));
    }

    @Test
    void negativePathRejectsIncompleteSampleAndWritesNoPartialState() throws Exception {
        ComprehensionTestRequest payload = PilotComprehensionServiceTest.buildCohort(
                "cohort-api-short", "notice-v2026.1", 12, 60);

        mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(payload)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INSUFFICIENT_DRIVER_SAMPLE"));

        assertThat(comprehensionService.listResults(TENANT)).isEmpty();
    }

    @Test
    void idempotencyReplayReturnsIdenticalRunWithoutDuplicationAndRejectsConflict() throws Exception {
        ComprehensionTestRequest payload = PilotComprehensionServiceTest.buildCohort(
                "cohort-api-idem", "notice-v2026.1", 20, 88);
        String json = objectMapper.writeValueAsString(payload);

        MvcResult first = mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "con19-idem-001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json))
                .andExpect(status().isCreated())
                .andReturn();

        MvcResult replay = mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "con19-idem-001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json))
                .andExpect(status().isCreated())
                .andReturn();

        assertThat(replay.getResponse().getContentAsString())
                .isEqualTo(first.getResponse().getContentAsString());
        assertThat(comprehensionService.listResults(TENANT)).hasSize(1);

        ComprehensionTestRequest differentPayload = PilotComprehensionServiceTest.buildCohort(
                "cohort-api-idem-different", "notice-v2026.1", 20, 90);
        mockMvc.perform(post(ENDPOINT)
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "con19-idem-001")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(differentPayload)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("IDEMPOTENCY_KEY_CONFLICT"));
    }

    @Test
    void unauthenticatedRequestIsRejectedWith401() throws Exception {
        ComprehensionTestRequest payload = PilotComprehensionServiceTest.buildCohort(
                "cohort-unauth", "notice-v2026.1", 20, 90);

        mockMvc.perform(post(ENDPOINT)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(payload)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("MISSING_BEARER_TOKEN"));
    }
}
