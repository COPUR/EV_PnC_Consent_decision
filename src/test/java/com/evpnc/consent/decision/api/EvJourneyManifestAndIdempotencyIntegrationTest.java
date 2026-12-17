package com.evpnc.consent.decision.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.evpnc.consent.decision.audit.AsyncDecisionAuditSink;
import com.evpnc.consent.decision.auth.LocalOidcIssuerService;
import com.evpnc.consent.decision.model.GrantProjection;
import com.evpnc.consent.decision.model.GrantStatus;
import com.evpnc.consent.decision.model.SafeguardProjection;
import com.evpnc.consent.decision.model.SafeguardStatus;
import com.evpnc.consent.decision.outbox.OutboxEvent;
import com.evpnc.consent.decision.outbox.OutboxRepository;
import com.evpnc.consent.decision.projection.ConsentReadModelStore;
import io.micrometer.core.instrument.MeterRegistry;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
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
import org.yaml.snakeyaml.Yaml;
import tools.jackson.databind.ObjectMapper;

/**
 * CON-39 EV-J1..J4 test-first verification for ASP manifest registration, Java 25 LTS build
 * target, CloudEvents {@code mandateid} header propagation, and idempotent grant/session commands.
 */
@SpringBootTest
@AutoConfigureMockMvc
class EvJourneyManifestAndIdempotencyIntegrationTest {

    private static final String TENANT = "tr-evpnc-emsp-01";
    private static final String HUB = "hubject";
    private static final String PURPOSE = "CHARGING_AUTHORISATION";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private ConsentReadModelStore readModelStore;

    @Autowired
    private AsyncDecisionAuditSink auditSink;

    @Autowired
    private OutboxRepository outboxRepository;

    @Autowired
    private LocalOidcIssuerService localIssuerService;

    @Autowired
    private MeterRegistry meterRegistry;

    private String bearerToken;

    @BeforeEach
    void reset() {
        readModelStore.clear();
        auditSink.clear();
        bearerToken = localIssuerService.authenticateAndIssue(
                "operator", "local-dev-operator-pass", TENANT, "http://localhost")
                .orElseThrow()
                .accessToken();
    }

    @Test
    @SuppressWarnings("unchecked")
    void apiManifestJava25ReleaseAndReadmeDocumentationAreValid() throws IOException {
        Path manifestPath = Path.of("api-manifest.yaml");
        assertThat(Files.exists(manifestPath)).isTrue();

        Map<String, Object> manifest = new Yaml().load(Files.readString(manifestPath, StandardCharsets.UTF_8));
        Map<String, Object> metadata = (Map<String, Object>) manifest.get("metadata");
        assertThat(metadata.get("serviceId")).isEqualTo("ev-pnc-consent-decision");
        assertThat((List<String>) metadata.get("cards")).contains("CON-36", "CON-39");

        Map<String, Object> spec = (Map<String, Object>) manifest.get("spec");
        assertThat((List<String>) spec.get("useCases")).contains("EV-J1", "EV-J2", "EV-J3", "EV-J4");

        Map<String, Object> contracts = (Map<String, Object>) spec.get("contracts");
        Map<String, Object> openapi = (Map<String, Object>) contracts.get("openapi");
        assertThat(openapi.get("version")).isEqualTo("3.1.0");
        assertThat(Files.exists(Path.of(String.valueOf(openapi.get("path"))))).isTrue();

        Map<String, Object> asyncapi = (Map<String, Object>) contracts.get("asyncapi");
        assertThat(asyncapi.get("version")).isEqualTo("3.0.0");
        for (String asyncSpec : (List<String>) asyncapi.get("specs")) {
            assertThat(Files.exists(Path.of(asyncSpec))).isTrue();
        }

        String buildGradle = Files.readString(Path.of("build.gradle"), StandardCharsets.UTF_8);
        assertThat(buildGradle).contains("options.release.set(25)");
        assertThat(buildGradle).doesNotContain("JavaLanguageVersion.of(26)");

        String readme = Files.readString(Path.of("README.md"), StandardCharsets.UTF_8);
        assertThat(readme).contains("Java 25");
        assertThat(readme).contains("api-manifest.yaml");
        assertThat(readme).contains("Api-Souq-Plus");
        assertThat(readme).contains("BDAT");
    }

    @Test
    void mandateHeaderPropagatesToOutboxAndGrantSessionCommandsHonorIdempotencyKey() throws Exception {
        String driverRef = "drv_evj_001";
        String mandateDeny = "mnd-evj2-deny-01";
        String evaluatePayload = """
                {
                  "driverRef": "%s",
                  "hubId": "%s",
                  "purposeCode": "%s",
                  "requestedDataCategories": ["EMAID_CONTRACT_REF"],
                  "correlationId": "corr-evj-mandate-deny"
                }
                """.formatted(driverRef, HUB, PURPOSE);

        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("X-Mandate-Id", mandateDeny)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(evaluatePayload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.outcome").value("DENY"));

        assertThat(auditSink.awaitPendingPersisted(Duration.ofSeconds(3))).isTrue();
        List<OutboxEvent> outboxRows = outboxRepository.findEvents(
                TENANT,
                List.of(OutboxRepository.PRODUCER_DECISION),
                null,
                List.of(),
                null,
                driverRef,
                10);
        assertThat(outboxRows).isNotEmpty();
        Map<String, Object> ceHeaders = objectMapper.readValue(outboxRows.get(0).headersJson(), Map.class);
        assertThat(ceHeaders.get("mandateid")).isEqualTo(mandateDeny);
        assertThat(ceHeaders.get("ce_id")).isNotNull();
        assertThat(ceHeaders.get("ce_type")).isEqualTo("ev.consent.decision-logged.v1");
        assertThat(ceHeaders.get("traceparent")).isNotNull();

        String anonDriver = "drv_evj_nomnd_001";
        String anonPayload = """
                {
                  "driverRef": "%s",
                  "hubId": "%s",
                  "purposeCode": "%s",
                  "requestedDataCategories": ["EMAID_CONTRACT_REF"],
                  "correlationId": "corr-evj-nomandate-deny"
                }
                """.formatted(anonDriver, HUB, PURPOSE);
        mockMvc.perform(post("/v1/decisions/evaluate")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(anonPayload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.outcome").value("DENY"));
        assertThat(auditSink.awaitPendingPersisted(Duration.ofSeconds(3))).isTrue();
        List<OutboxEvent> anonRows = outboxRepository.findEvents(
                TENANT, List.of(OutboxRepository.PRODUCER_DECISION), null, List.of(), null, anonDriver, 10);
        assertThat(anonRows).isNotEmpty();
        Map<String, Object> anonHeaders = objectMapper.readValue(anonRows.get(0).headersJson(), Map.class);
        assertThat(anonHeaders).doesNotContainKey("mandateid");

        UUID safeguardId = UUID.randomUUID();
        Instant now = Instant.now();
        readModelStore.upsertSafeguard(new SafeguardProjection(
                safeguardId,
                TENANT,
                1L,
                HUB,
                "DE",
                "STANDARD_CONTRACT",
                SafeguardStatus.ACTIVE,
                "kvkk-scc-2026-01",
                now.minusSeconds(60),
                now.plusSeconds(3600),
                now));

        String grantReq = """
                {
                  "driverRef": "drv_evj_idem_002",
                  "hubId": "%s",
                  "purposeCode": "%s",
                  "dataCategories": ["EMAID_CONTRACT_REF"],
                  "safeguardId": "%s",
                  "emaid": "TR*EMS*EVJ2*001",
                  "spendCapMinor": 100000
                }
                """.formatted(HUB, PURPOSE, safeguardId);

        MvcResult firstGrant = mockMvc.perform(post("/v1/grants")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "idem-grant-evj1-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(grantReq))
                .andExpect(status().isCreated())
                .andReturn();
        MvcResult replayGrant = mockMvc.perform(post("/v1/grants")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "idem-grant-evj1-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(grantReq))
                .andExpect(status().isCreated())
                .andReturn();

        Map<?, ?> firstGrantBody = objectMapper.readValue(firstGrant.getResponse().getContentAsString(), Map.class);
        Map<?, ?> replayGrantBody = objectMapper.readValue(replayGrant.getResponse().getContentAsString(), Map.class);
        assertThat(replayGrantBody.get("grantId")).isEqualTo(firstGrantBody.get("grantId"));
        assertThat(replayGrantBody.get("receiptJws")).isEqualTo(firstGrantBody.get("receiptJws"));

        readModelStore.upsertGrant(new GrantProjection(
                UUID.fromString(String.valueOf(firstGrantBody.get("grantId"))),
                TENANT,
                2L,
                "drv_evj_idem_002",
                HUB,
                Set.of(PURPOSE),
                Set.of("EMAID_CONTRACT_REF"),
                GrantStatus.ACTIVE,
                safeguardId,
                now.minusSeconds(30),
                now.plusSeconds(3600),
                null,
                now));

        String sessionReq = """
                {
                  "driverRef": "drv_evj_idem_002",
                  "hubId": "%s",
                  "emaid": "TR*EMS*EVJ2*001",
                  "purposeCode": "%s",
                  "requestedDataCategories": ["EMAID_CONTRACT_REF"],
                  "amountMinor": 80000,
                  "currency": "TRY"
                }
                """.formatted(HUB, PURPOSE);

        MvcResult firstSession = mockMvc.perform(post("/v1/sessions/authorize")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "idem-sess-evj2-01")
                        .header("X-Mandate-Id", "mnd-evj2-session-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(sessionReq))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionState").value("CAPTURED"))
                .andReturn();
        MvcResult replaySession = mockMvc.perform(post("/v1/sessions/authorize")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "idem-sess-evj2-01")
                        .header("X-Mandate-Id", "mnd-evj2-session-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(sessionReq))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionState").value("CAPTURED"))
                .andReturn();

        Map<?, ?> firstSessBody = objectMapper.readValue(firstSession.getResponse().getContentAsString(), Map.class);
        Map<?, ?> replaySessBody = objectMapper.readValue(replaySession.getResponse().getContentAsString(), Map.class);
        assertThat(replaySessBody.get("sessionId")).isEqualTo(firstSessBody.get("sessionId"));

        String followUpReq = """
                {
                  "driverRef": "drv_evj_idem_002",
                  "hubId": "%s",
                  "emaid": "TR*EMS*EVJ2*001",
                  "purposeCode": "%s",
                  "requestedDataCategories": ["EMAID_CONTRACT_REF"],
                  "amountMinor": 20000,
                  "currency": "TRY"
                }
                """.formatted(HUB, PURPOSE);
        mockMvc.perform(post("/v1/sessions/authorize")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "idem-sess-evj2-02")
                        .header("X-Mandate-Id", "mnd-evj2-session-01")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(followUpReq))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionState").value("CAPTURED"));

        assertThat(meterRegistry.find("evpnc.decision.idempotency.replay").counter()).isNotNull();
        assertThat(meterRegistry.find("evpnc.decision.idempotency.replay").counter().count())
                .isGreaterThanOrEqualTo(2.0d);

        String conflictSessionReq = """
                {
                  "driverRef": "drv_evj_idem_002",
                  "hubId": "%s",
                  "emaid": "TR*EMS*EVJ2*001",
                  "purposeCode": "%s",
                  "requestedDataCategories": ["EMAID_CONTRACT_REF"],
                  "amountMinor": 25000,
                  "currency": "TRY"
                }
                """.formatted(HUB, PURPOSE);
        mockMvc.perform(post("/v1/sessions/authorize")
                        .header("Authorization", "Bearer " + bearerToken)
                        .header("X-Tenant-Id", TENANT)
                        .header("Idempotency-Key", "idem-sess-evj2-02")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(conflictSessionReq))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("IDEMPOTENCY_KEY_CONFLICT"));
    }
}
